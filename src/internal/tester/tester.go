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
	"net/netip"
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
// 仍然声称复用了延迟、落地或解锁结论。
func retryReuseDetail(rep NodeReport) string {
	var reused []string
	if rep.TTFBMs > 0 || rep.P95Ms > 0 || rep.P95Samples > 0 {
		reused = append(reused, "延迟")
	}
	if rep.LandingIP != "" && rep.LandingIP != "-" {
		reused = append(reused, "落地")
	}
	if len(rep.Unlocks) > 0 {
		reused = append(reused, "解锁")
	}
	if len(reused) == 0 {
		return "仅重测带宽；前置阶段未获得可复用结果"
	}
	return "仅重测带宽；复用已获得的" + strings.Join(reused, "、") + "结果"
}

// MinP95Samples 是 P95 被认为有统计意义的最小样本数；exporter 据此决定是否输出 P95。
const MinP95Samples = 20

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
	P95Ms         float64 // 成功样本的 95 分位 RTT（优先剔除冷重连；若持续 Connection: close 超上限则回退计入；失败样本不计入）
	P95Samples    int     // 成功采样数；不足 20 时 P95 不可用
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
	TruncatedStage string // 被截断的阶段短名：延迟采样 / 落地识别 / 解锁检测 / 带宽测速
	SpeedFailed    bool   // 节点存活且未因预算截断，但下载测速未能测得有效带宽（0 MB/s）
}

// ProgressFunc 节点完成进度回调
type ProgressFunc func(done, total int, report NodeReport)

// Runner 批量节点检测调度器
type Runner struct {
	cfg               *config.Config
	bucket            *ratelimit.Bucket
	heavySem          chan struct{}
	speedSem          chan struct{}
	speedPipeSem      chan struct{} // 限制同时进入重阶段+测速排队的存活节点数；worker 全被存活节点占满时仍可能等待，不承诺保留专用死节点槽位
	preflightHints    preflight.Hints
	sink              *debuglog.Sink
	debug             bool
	captureKernelLogs bool
	reused            atomic.Int64 // 因「配置完全相同」而复用检测结果的行数（1:1 输出，但不是逐行拨号）
}

// ReusedRowCount 返回本次运行里复用了别人检测结果的行数（0 表示每行都独立拨号）。
func (r *Runner) ReusedRowCount() int {
	return int(r.reused.Load())
}

// SetDiagnostics 注入崩溃日志写入器与详细诊断开关（-debug）；内核日志采集可再通过 SetKernelLogCapture 单独控制。
func (r *Runner) SetDiagnostics(sink *debuglog.Sink, debug bool) {
	r.sink = sink
	r.debug = debug
	r.captureKernelLogs = debug
}

// SetKernelLogCapture 单独控制是否采集 Mihomo 进程级内核日志（避免仅开启崩溃日志时误采内核日志）。
func (r *Runner) SetKernelLogCapture(enabled bool) {
	r.captureKernelLogs = enabled
}

// SetPreflightHints 注入预检阶段得到的不可达/DNS无结果域名提示（不直接判死，仅减少冗余备用探测）。
func (r *Runner) SetPreflightHints(h preflight.Hints) {
	r.preflightHints = h
}

// newSpeedLimitBucket 在第三方令牌桶构造前完成数值边界检查。异常配置由
// validate/main 拒绝；这里仍失败闭合，直接调用 NewRunner 也不会 panic。
func newSpeedLimitBucket(miBPerSec float64) (bucket *ratelimit.Bucket) {
	if miBPerSec <= 0 || math.IsNaN(miBPerSec) || math.IsInf(miBPerSec, 0) || miBPerSec > config.MaxTotalSpeedLimitMiBS {
		return nil
	}
	bytesPerSec := miBPerSec * 1024 * 1024
	if math.IsInf(bytesPerSec, 0) || bytesPerSec > float64(math.MaxInt64/5) {
		return nil
	}
	if bytesPerSec < 1 {
		bytesPerSec = 1
	}
	capBytes := max(int64(bytesPerSec/5), 64*1024)
	defer func() {
		if recover() != nil {
			bucket = nil
		}
	}()
	return ratelimit.NewBucketWithRate(bytesPerSec, capBytes)
}

// NewRunner 创建检测调度器
func NewRunner(cfg *config.Config) *Runner {
	proxyclient.SetupMihomo(cfg.Network.DNSServers, cfg.Network.EnableIPv6)

	bucket := newSpeedLimitBucket(cfg.SpeedTest.TotalSpeedLimitMiBS)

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
			r.sink.WriteNodePanic(entry.Index, entry.Name, recovered)
			rep = deadReportKind(entry, "检测时发生内部异常，请查看诊断日志", "internal")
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

// cutUnlockResults 预算在解锁阶段耗尽时，把因 ctx 取消而失败/跳过的平台统一标成「未检测」，
// 避免诊断链路把它们显示成「网络错误」（那是平台的 10s 超时或节点不通的语义，不是预算）。
// 已经得出解锁/锁定结论的平台保持原样。
func cutUnlockResults(unlocks map[string]unlock.Result) {
	for id, res := range unlocks {
		// 已完成的解锁/锁区结论不会因为后续预算耗尽而被改写。
		if res.Status == unlock.StatusUnlocked || res.Status == unlock.StatusLocked {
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
		if res.Status == unlock.StatusUnlocked || res.Status == unlock.StatusLocked {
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

// testSingleNodeAttempt 单次完整检测（一个节点一轮：延迟 → 落地识别 → 解锁 → 带宽），并把过程写入诊断链路。
// 解锁 trace 与落地国家作为返回值交回；整节点重测共享同一份 nodeBudget，避免重置总预算。
func (r *Runner) testSingleNodeAttempt(ctx context.Context, entry parser.NodeEntry, attempt, maxAttempts int, budget *nodeBudget, tr *debuglog.NodeTrace) (rep NodeReport, attemptCountry string, attemptUnlock []debuglog.UnlockTraceLine) {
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
	if budget == nil {
		budget = newNodeBudget(r.nodeBudgetDuration())
	}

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
		latHTTPCli       *http.Client
		latTarget        string
		coldElapsed      time.Duration
		coldStart        time.Time
		tunnelProvenHTTP bool
	)
	if r.cfg.Latency.Enabled {
		coldStart = time.Now()
		latCtx, cancelLat := budget.context(ctx)
		latHTTPCli, latTarget, _, tunnelProvenHTTP = r.probeColdConnect(latCtx, pClient, &rep)
		cancelLat()
		coldElapsed = time.Since(coldStart)
		budget.settle(coldElapsed)
		if ctx.Err() != nil && !rep.Alive {
			// 父任务取消发生在途时，不能把 context canceled 当成节点网络故障。
			rep.FailureKind = "cancelled"
			rep.ErrorMsg = "任务已取消"
			rep.FailureReason = ReasonNone
			if r.cfg.Latency.Enabled {
				addStage(tr, "阶段1 延迟采样（TTFB / P95）", coldStart, false, stage1Detail(&rep))
			}
			return rep, attemptCountry, attemptUnlock
		}
		// 预算在冷启动探测期间就耗尽（只有把预算配得比两次探测超时还短才会发生）:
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
		// 已收到任何 HTTP 响应（包括非 2xx）都证明请求到达了 HTTP 层；
		// 非 2xx 仍不算可用延迟，但应继续用独立证据判断，而不是直接按死节点早退。
		if !rep.Alive && r.cfg.SpeedTest.SkipIfDead && !tunnelProvenHTTP {
			addStage(tr, "阶段1 延迟采样（TTFB / P95）", coldStart, rep.Alive, stage1Detail(&rep))
			return rep, attemptCountry, attemptUnlock
		}
	}

	// 限制同时进入重阶段+测速排队的存活节点总数，降低测速拥塞占满全部 worker 的概率。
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

		// 阶段 2：识别落地 IP 与国家/地区码；关闭时仍可用独立的延迟/连通探测判断存活。
		geoStart := time.Now()
		var country string
		if r.cfg.Network.SkipGeo {
			addStage(tr, "阶段2 落地 IP / 地区识别", geoStart, false, "已跳过（network.skip_geo / -no-geo）")
		} else {
			geoCtx, cancelGeo := budget.context(ctx)
			ip, cc := r.detectLandingGeo(geoCtx, pClient)
			cancelGeo()
			country = cc
			rep.LandingIP = ip
			if country != "" {
				rep.Region = country
			}
			if tr != nil {
				attemptCountry = country
			}
			if country != "" || (!r.cfg.Latency.Enabled && ip != "") {
				rep.Alive = true
				rep.ErrorMsg = ""
				rep.FailureKind = ""
			}
			budget.settle(time.Since(geoStart))
			addStage(tr, "阶段2 落地 IP / 地区识别", geoStart, country != "", fmt.Sprintf("ip=%s loc=%s", rep.LandingIP, rep.Region))
		}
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
			timeout := config.LatencyTimeoutDuration(r.cfg.Latency.TimeoutMS)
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
				rep.FailureReason = first.Reason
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
				BaseTransport: pClient.Transport,
				// Shared IP/Tor singleflights belong to the whole run, not to
				// this node's short-lived unlock budget.
				RootCtx:        ctx,
				LandingIP:      rep.LandingIP,
				LandingCountry: country,
				IPApiURL:       r.cfg.Unlock.IPApiURL,
				IPHTTPSURL:     r.cfg.Unlock.IPHTTPSURL,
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
			if !rep.Alive && hasConclusiveUnlock(rep.Unlocks) {
				rep.Alive = true
				rep.ErrorMsg = ""
				rep.FailureKind = ""
			}
			addStage(tr, "阶段3 流媒体 / AI 解锁检测", unlockStart, true, fmt.Sprintf("%d 项检测完成", len(rep.Unlocks)))
			if budget.exhausted() {
				cutUnlockResults(rep.Unlocks)
				syncCutUnlockTrace(attemptUnlock, rep.Unlocks)
				if !rep.Alive {
					rep.FailureKind = "budget"
					rep.ErrorMsg = "单节点总预算耗尽，解锁检测未完成"
				}
				if budget.markTruncated(&rep, "解锁检测", tr, unlockStart) {
					earlyExit = true
					return
				}
			}
		}
	}()
	if earlyExit {
		return rep, attemptCountry, attemptUnlock
	}

	// 阶段 4：受控并发下载测速（独立信号量，避免大量节点同时抢占本地下行带宽导致测速失真）
	// 零带宽自动重测仅重跑阶段 4，复用已测得的延迟、落地与解锁结果，避免重复消耗 30 次 RTT 与全部解锁请求。
	if r.cfg.SpeedTest.Enabled && (rep.Alive || tunnelProvenHTTP || !r.cfg.Latency.Enabled || !r.cfg.SpeedTest.SkipIfDead) {
		for {
			if budget.exhausted() {
				if !rep.Alive {
					rep.FailureKind = "budget"
					rep.ErrorMsg = "单节点总预算耗尽，带宽测速未完成"
				}
				rep.SpeedFailed = false
				budget.markTruncated(&rep, "带宽测速", tr, time.Now())
				break
			}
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
			if budget.exhausted() {
				if !rep.Alive {
					rep.FailureKind = "budget"
					rep.ErrorMsg = "单节点总预算耗尽，带宽测速未完成"
				}
				rep.SpeedFailed = false
				budget.markTruncated(&rep, "带宽测速", tr, dlStart)
				break
			}
			if !rep.Alive {
				break
			}
			rep.SpeedFailed = true
			if !r.cfg.Advanced.Retry.Enabled || !r.cfg.Advanced.Retry.RetryZeroSpeed || rep.Attempts >= maxAttempts || ctx.Err() != nil {
				break
			}
			// 释放测速并发位后再退避，避免睡眠期间占住 speedSem；退避期间取消则不记为已重测。
			backoffStart := time.Now()
			cancelled := false
			select {
			case <-ctx.Done():
				cancelled = true
			case <-time.After(time.Duration(rep.Attempts) * retryBackoffStep):
			}
			budget.settle(time.Since(backoffStart))
			if cancelled || ctx.Err() != nil {
				break
			}
			if markRetryBudgetTruncated(&rep, budget, "带宽测速", tr, backoffStart) {
				break
			}
			rep.Retried = true
			rep.RetryReason = "带宽为 0"
			if tr != nil {
				tr.Stages = append(tr.Stages, debuglog.Stage{
					Name:   fmt.Sprintf("第 %d 次尝试结论：带宽为 0 → 仅重测带宽", rep.Attempts),
					OK:     false,
					Detail: retryReuseDetail(rep),
				})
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
			if rep.FailureKind == "cancelled" && rep.Attempts == 0 {
				trace.Attempts = 0
			} else {
				trace.Attempts = max(rep.Attempts, 1)
			}
			if err := r.sink.WriteNodeTrace(trace); err != nil {
				r.sink.RecordTraceFailure(entry.Index, entry.Name, err)
			}
		}()
	}
	budget := newNodeBudget(r.nodeBudgetDuration())
	hasRep := false
	attemptsMade := 0
	// IPv6 字面量入口 + network.enable_ipv6=false：Mihomo 的 DisableIPv6 会把它当作
	// 「只能解析 IPv4」而返回 ip version error，拨号层再统一包装成 "dns resolve failed"，
	// 最终被归类成「域名解析失败（DNS 无结果）」。真因是配置限制且必然失败：
	// 这里在拨号前给出明确原因，同时省掉必然失败的重测与超时等待。
	skipDial := false
	if !r.cfg.Network.EnableIPv6 && isIPv6LiteralServer(entry.Server) {
		rep = deadReportKind(entry, msgIPv6Disabled, "network")
		rep.FailureReason = ReasonIPv6Disabled
		hasRep = true
		skipDial = true
		if trace != nil {
			trace.Stages = append(trace.Stages, debuglog.Stage{
				Name:   "第 1 次尝试 · 入口为 IPv6 字面量",
				OK:     false,
				Detail: fmt.Sprintf("server=%s，network.enable_ipv6=false，跳过拨号", entry.Server),
			})
		}
	}
	for attempt := 1; attempt <= maxAttempts && !skipDial; attempt++ {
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
		if trace != nil && r.captureKernelLogs {
			// 为单次尝试的分隔标题预留 1 行，避免 debuglog 按 MaxLogLines 截取末尾时把标题与头部裁掉。
			captureLimit := max(r.cfg.Advanced.DebugLogMaxPerNode-1, 1)
			stopKernel = kernellog.CaptureFiltered(&kernelLines, captureLimit, makeKernelLogFilter(entry, nodeHosts), &kernelStats)
		}

		var curCountry string
		var curUnlock []debuglog.UnlockTraceLine
		cur := func() NodeReport {
			defer stopKernel()
			var rCur NodeReport
			rCur, curCountry, curUnlock = r.testSingleNodeAttempt(ctx, entry, attempt, maxAttempts, budget, trace)
			return rCur
		}()
		attemptsMade = max(attemptsMade, cur.Attempts)

		if trace != nil && (len(kernelLines) > 0 || kernelStats.Filtered > 0) {
			if kernelStats.Filtered > 0 {
				trace.Kernel = append(trace.Kernel, fmt.Sprintf("--- 第 %d 次尝试期间的进程级内核日志（已过滤 %d 条日志，仍可能包含并发共享日志） ---", attempt, kernelStats.Filtered))
			} else {
				trace.Kernel = append(trace.Kernel, fmt.Sprintf("--- 第 %d 次尝试期间的进程级内核日志（可能包含其他节点，不代表本节点） ---", attempt))
			}
			trace.Kernel = append(trace.Kernel, kernelLines...)
		}

		// 重测结果择优：任一次成功即认为节点可用；后续重测若因总预算耗尽停止，保留截断状态。
		// 注：cur.Alive 为 true 时本循环立即退出，不会再进入双成功分支。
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
		case !cur.Alive && !rep.Alive && (cur.FailureKind == "budget" || cur.Truncated):
			prevRetried, prevReason := rep.Retried, rep.RetryReason
			rep = cur
			if !rep.Retried {
				rep.Retried, rep.RetryReason = prevRetried, prevReason
			}
			if trace != nil {
				if cur.LandingIP != "" {
					trace.LandingIP = cur.LandingIP
				}
				if curCountry != "" {
					trace.LandingCountry = curCountry
				}
				if len(curUnlock) > 0 {
					trace.Unlock = curUnlock
				}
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
		if markRetryBudgetTruncated(&rep, budget, "整节点重测", trace, time.Now()) {
			break
		}
		// 重测前短暂退避，避开瞬时拥塞；退避期间取消则不记为已重测。
		backoffStart := time.Now()
		cancelled := false
		select {
		case <-ctx.Done():
			cancelled = true
		case <-time.After(time.Duration(attempt) * retryBackoffStep):
		}
		budget.settle(time.Since(backoffStart))
		if cancelled || ctx.Err() != nil {
			break
		}
		if markRetryBudgetTruncated(&rep, budget, "整节点重测", trace, backoffStart) {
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
	}

	if rep.FailureKind == "cancelled" && attemptsMade == 0 {
		rep.Attempts = 0
	} else {
		rep.Attempts = max(attemptsMade, 1)
	}
	return rep
}

func isNonRetryableDeadError(cur NodeReport) bool {
	if cur.FailureKind == "parse" || cur.FailureKind == "budget" || cur.FailureKind == "cancelled" || cur.Truncated {
		return true
	}
	if cur.ErrorMsg == msgProxyAuth || cur.ErrorMsg == msgIPv6Disabled {
		return true
	}
	return false
}

// isIPv6LiteralServer 判断入口地址是否为 IPv6 字面量（接受 host:port / [v6]:port / 裸 v6 三种写法）。
func isIPv6LiteralServer(server string) bool {
	host := strings.TrimSpace(server)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	addr, err := netip.ParseAddr(strings.Trim(host, "[]"))
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	// 回环/未指定地址不参与该判定：它们由本机直连处理，不受 enable_ipv6 影响。
	return addr.Is6() && !addr.IsLoopback() && !addr.IsUnspecified()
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

func isWeakUnlockResult(r unlock.Result) bool {
	if r.RawValue != "" {
		return r.RawValue == "-" || r.RawValue == "未知" || r.RawValue == "未核全"
	}
	return r.Status != unlock.StatusUnlocked && r.Status != unlock.StatusLocked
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
	if firstErr == msgProxyAuth {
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
	httpCli, targetURL, ok, _ := r.probeColdConnect(ctx, pClient, rep)
	if !ok {
		return
	}
	r.sampleKeepAliveRTT(ctx, httpCli, targetURL, rep)
}

// hasHTTPResponse 只判断是否已经收到 HTTP 响应。非 2xx 不能作为可用延迟样本，
// 但它仍证明请求到达了 HTTP 层，后续应使用独立的落地、解锁和测速证据，而不是直接判死。
// 拨号/代理握手失败等没有响应的错误仍由 StatusCode==0 表示，会走 skip_if_dead 的快速判死。
func hasHTTPResponse(code int) bool {
	return code != 0
}

// minFallbackProbeBudget 是发起备用探测所需的最小剩余预算。
// 首源已经耗光 latency.timeout_ms 时，备用探测只会把同一个超时白等第二遍
// （实测 221 个节点里有 60 个走到这条路，两次都失败、合计 183s，救回 0 个），
// 因此剩余不足这个值时直接判不可达；首源快速失败时剩余预算通常有几秒，第二意见照常保留。
const minFallbackProbeBudget = 500 * time.Millisecond

func (r *Runner) probeColdConnect(ctx context.Context, pClient *proxyclient.Client, rep *NodeReport) (*http.Client, string, bool, bool) {
	if errors.Is(ctx.Err(), context.Canceled) {
		rep.Alive = false
		rep.ErrorMsg = "任务已取消"
		rep.FailureKind = "cancelled"
		rep.FailureReason = ReasonNone
		return nil, "", false, false
	}
	pingTimeout := config.LatencyTimeoutDuration(r.cfg.Latency.TimeoutMS)
	httpCli := pClient.HTTPClient(pingTimeout, 3)

	targetURL := r.cfg.Latency.ProbeURL
	// 第 0 次：冷启动连接（包含代理握手 + TLS 握手 + HTTP 首字节响应 -> TTFB）
	probeStarted := time.Now()
	cold := probeHTTPOnceTimed(ctx, httpCli, targetURL, pingTimeout, true)
	ttfbMs, ok, firstErr := cold.Ms, cold.OK, cold.Err
	if !ok {
		if errors.Is(ctx.Err(), context.Canceled) {
			rep.Alive = false
			rep.ErrorMsg = "任务已取消"
			rep.FailureKind = "cancelled"
			rep.FailureReason = ReasonNone
			return nil, "", false, hasHTTPResponse(cold.StatusCode)
		}
		if r.shouldSkipFallbackProbe(rep.Type, rep.Server, firstErr) {
			rep.Alive = false
			rep.ErrorMsg = firstErr
			rep.FailureReason = cold.Reason
			if rep.ErrorMsg == "" {
				rep.ErrorMsg = "连接超时或握手不可达"
				rep.FailureReason = ReasonTimeout
			}
			rep.FailureKind = "network"
			if r.debug {
				rep.rawErr = cold.RawErr
			}
			rep.ColdTiming = cold.Timing
			return nil, "", false, hasHTTPResponse(cold.StatusCode)
		}
		// 冷启动失败时，换用备用探测地址再确认 1 次（既排除单站点偶发阻断，又避免死节点重复空耗超时）
		coldPrimaryMs := cold.Ms
		altURL := r.cfg.Latency.FallbackProbeURL
		if altURL == "" {
			altURL = targetURL
		}
		// 备用探测与首源共享同一份超时预算：首源已经把 latency.timeout_ms 耗光时，
		// 再发起备用探测只是把同一个超时白等第二遍（实测 221 节点里有 60 个走到这里，
		// 两次都失败、合计 183s，其中 15 个各烧 10s，救回 0 个）。
		// 首源快速失败（认证错误 / 连接被拒 / 握手失败）时仍有剩余预算，备用探测照常做第二意见。
		var alt probeOutcome
		if remaining := pingTimeout - time.Since(probeStarted); remaining >= minFallbackProbeBudget {
			alt = probeHTTPOnceTimed(ctx, httpCli, altURL, remaining, true)
		} else if r.debug {
			rep.fallbackNote = fmt.Sprintf("首源耗掉 %.1fs，剩余预算不足，未再发起备用探测", pingTimeout.Seconds())
		}
		if alt.OK {
			cold = alt
			ttfbMs, ok, targetURL = alt.Ms, true, altURL
			if r.debug {
				rep.fallbackNote = fmt.Sprintf("首源失败 %.1fs 后备用探测成功", coldPrimaryMs/1000)
			}
		} else {
			if errors.Is(ctx.Err(), context.Canceled) {
				rep.Alive = false
				rep.ErrorMsg = "任务已取消"
				rep.FailureKind = "cancelled"
				rep.FailureReason = ReasonNone
				return nil, "", false, hasHTTPResponse(cold.StatusCode) || hasHTTPResponse(alt.StatusCode)
			}
			rep.Alive = false
			rep.ErrorMsg = "连接超时或握手不可达"
			rep.FailureKind = "network"
			rep.FailureReason = cold.Reason
			if firstErr != "" {
				rep.ErrorMsg = firstErr
			} else {
				rep.FailureReason = ReasonTimeout
			}
			if r.debug {
				rep.rawErr = cold.RawErr
			}
			rep.ColdTiming = cold.Timing
			if r.debug && !strings.Contains(rep.fallbackNote, "未再发起备用探测") {
				rep.fallbackNote = fmt.Sprintf("首源失败 %.1fs 后备用探测也失败", coldPrimaryMs/1000)
			}
			return nil, "", false, hasHTTPResponse(cold.StatusCode) || hasHTTPResponse(alt.StatusCode)
		}
	}

	rep.Alive = true
	rep.TTFBMs = math.Round(ttfbMs)
	rep.ColdTiming = cold.Timing
	return httpCli, targetURL, true, false
}


func (r *Runner) sampleKeepAliveRTT(ctx context.Context, httpCli *http.Client, targetURL string, rep *NodeReport) {
	pingTimeout := config.LatencyTimeoutDuration(r.cfg.Latency.TimeoutMS)
	totalCount := r.cfg.Latency.PingCount
	if totalCount > config.MaxLatencyPingCount {
		totalCount = config.MaxLatencyPingCount
	}
	if totalCount < 0 {
		totalCount = 0
	}
	samples := make([]float64, 0, totalCount)

	// 在 Keep-Alive 连接上执行 PingCount 轮 RTT 采样。
	// 若偶发连接重建（Reused=false），剔除冷启动握手样本以免拉高 P95；
	// 若持续出现非复用响应超过剔除上限（如服务端始终返回 Connection: close），则回退计入后续样本以避免样本归零。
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

	// 调用点（probeColdConnect 成功、生产路径的 rep.Alive 守卫）已保证节点可达，这里只记样本。
	rep.P95Samples = len(samples)
	if len(samples) < MinP95Samples {
		return
	}

	slices.Sort(samples)
	rep.P95Ms = math.Round(calcPercentile(samples, 95))
}

func probeKeepAliveOnce(parentCtx context.Context, cli *http.Client, targetURL string, timeout time.Duration) (float64, bool, bool) {
	out := probeHTTPOnceTimedOpts(parentCtx, cli, targetURL, timeout, false, true)
	return out.Ms, out.OK, out.Reused
}

// probeHTTPOnceDetail 发一次探测请求，返回耗时 / 成功与否 / 失败原因（用于 -debug 诊断链路）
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
	Ms         float64
	OK         bool
	Reused     bool
	StatusCode int
	Err        string
	Reason     FailureReason // Err 的稳定分类，与 Err 由同一次 classifyRequestError 产出
	RawErr     string        // 翻译前的原始错误（仅详细诊断采集，进诊断链路不进 CSV）
	Timing     ProbeTiming
}

// timingCollector 并发安全地收集 httptrace 时间点（双栈拨号按 network+addr 配对 ConnectStart/ConnectDone）
type timingCollector struct {
	mu            sync.Mutex
	start         time.Time // 发请求的时刻（TTFB 起点，与引入分段前保持一致）
	getConn       time.Time
	connectStarts map[string]time.Time
	connectStart  time.Time
	connectDone   time.Time
	tlsStart      time.Time
	tlsDone       time.Time
	connReady     time.Time
	firstByteAt   time.Time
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
		// ConnectStart/Done 由 net.Dialer 内部触发（internal/nettrace），按 network+addr 配对，
		// 避免双栈竞速把 A 地址的启动等待算进 B 地址的 TCP 连接耗时。
		ConnectStart: func(network, addr string) {
			c.mu.Lock()
			defer c.mu.Unlock()
			if c.connectStarts == nil {
				c.connectStarts = make(map[string]time.Time)
			}
			key := network + "\x00" + addr
			if _, exists := c.connectStarts[key]; !exists {
				c.connectStarts[key] = time.Now()
			}
		},
		ConnectDone: func(network, addr string, err error) {
			c.mu.Lock()
			defer c.mu.Unlock()
			key := network + "\x00" + addr
			started, ok := c.connectStarts[key]
			delete(c.connectStarts, key)
			if err == nil && ok && c.connectDone.IsZero() {
				c.connectStart = started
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
	req.Header.Set("User-Agent", probeUserAgent)

	// 对探测请求禁止重定向，避免登录或劫持页面的 200 被当作成功。
	probeClient := *cli
	probeClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := probeClient.Do(req)
	timing, firstByteDur := col.snapshot()
	statusCode := 0
	if resp != nil {
		statusCode = resp.StatusCode
	}
	if err != nil {
		if resp != nil && resp.Body != nil {
			_ = resp.Body.Close()
		}
		// 失败时也带上已捕获的分段（例如隧道建好了但 TLS 握手失败），诊断链路能看到卡在哪一段。
		// Do 可能同时返回响应和错误；保留状态码，便于区分“已收到 HTTP 响应”和“未建立连接”。
		reason, msg := classifyRequestError(err)
		return probeOutcome{StatusCode: statusCode, Err: msg, Reason: reason, RawErr: err.Error(), Timing: timing}
	}
	_, copyErr := io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	if copyErr != nil || reqCtx.Err() != nil {
		readErr := copyErr
		if readErr == nil {
			readErr = reqCtx.Err()
		}
		reason, msg := classifyRequestError(readErr)
		return probeOutcome{StatusCode: statusCode, Err: msg, Reason: reason, RawErr: readErr.Error(), Timing: timing}
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return probeOutcome{StatusCode: statusCode, Err: fmt.Sprintf("探测地址返回 HTTP %d", statusCode), Timing: timing}
	}

	elapsed := time.Since(start)
	if traceTTFB && firstByteDur > 0 {
		elapsed = firstByteDur
	}
	ms := float64(elapsed.Microseconds()) / 1000.0
	if ms < 1 {
		ms = 1
	}
	return probeOutcome{StatusCode: statusCode, Ms: ms, OK: true, Reused: reused.Load(), Timing: timing}
}

// stage1Detail 阶段 1 的诊断明细：失败原因 + 冷启动分段耗时（有数据时才附上）
func stage1Detail(rep *NodeReport) string {
	detail := rep.ErrorMsg
	if rep.P95Samples > 0 {
		sample := fmt.Sprintf("RTT 样本 %d", rep.P95Samples)
		if rep.P95Samples < MinP95Samples {
			sample += "（不足 20，P95 记为 -）"
		}
		if detail != "" {
			detail += "｜" + sample
		} else {
			detail = sample
		}
	}
	if rep.rawErr != "" {
		if detail != "" {
			detail += "｜"
		}
		detail += "原始错误 " + rep.rawErr
	}
	if rep.fallbackNote != "" {
		if detail != "" {
			detail += "｜"
		}
		detail += rep.fallbackNote
	}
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

func stripHTTPURLs(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		rest := s[i:]
		low := strings.ToLower(rest)
		if strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://") {
			j := i
			for j < len(s) && s[j] != ' ' && s[j] != '\t' && s[j] != '\n' && s[j] != '\r' && s[j] != '"' && s[j] != '\'' && s[j] != ')' && s[j] != ']' {
				j++
			}
			i = j
			continue
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

// classifyRequestError 把 net/http 的底层错误归类为稳定枚举并翻译成中文，便于在诊断日志里快速定位。
// 分类与文案由同一次判断产出，避免「改文案 → 分类失效」。
func classifyRequestError(err error) (FailureReason, string) {
	if err == nil {
		return ReasonNone, ""
	}
	target := err
	var ue *url.Error
	if errors.As(err, &ue) && ue.Err != nil {
		target = ue.Err
	}
	lower := strings.ToLower(stripHTTPURLs(target.Error()))
	switch {
	case (strings.Contains(lower, "quic") || strings.Contains(lower, "no recent network activity")) &&
		(strings.Contains(lower, "context deadline exceeded") || strings.Contains(lower, "timeout")):
		// QUIC 栈的超时文案天然带 timeout/deadline（如 quic-go 的
		// "timeout: no recent network activity"），必须赶在通用超时判断之前，
		// 否则后面的 QUIC 分支不可达，QUIC 节点会被误报成普通连接超时。
		// 不带超时字样的 QUIC 证书错误仍走后面的 TLS 判断。
		return ReasonQUIC, "QUIC 连接失败或超时（可能 UDP 被阻断）"
	case strings.Contains(lower, "context deadline exceeded"), strings.Contains(lower, "timeout"), strings.Contains(lower, "i/o timeout"):
		return ReasonTimeout, "连接超时（可能端口被墙 / 节点不可达）"
	case strings.Contains(lower, "connection refused"):
		return ReasonRefused, "连接被拒绝（服务端未监听该端口）"
	case strings.Contains(lower, "connection reset"):
		return ReasonReset, "连接被重置（可能被中间设备阻断）"
	case strings.Contains(lower, "no such host"), strings.Contains(lower, "dns resolve failed"), strings.Contains(lower, "couldn't find ip"):
		return ReasonDNS, "域名解析失败（DNS 无结果）"
	case strings.Contains(lower, "tls"), strings.Contains(lower, "x509"), strings.Contains(lower, "handshake"), strings.Contains(lower, "certificate"), strings.Contains(lower, "fingerprint"), strings.Contains(lower, "crypto_error"):
		return ReasonTLS, "TLS/握手失败（证书或 SNI 不匹配）"
	case strings.Contains(lower, "quic"), strings.Contains(lower, "no recent network activity"):
		return ReasonQUIC, "QUIC 连接失败或超时（可能 UDP 被阻断）"
	case strings.Contains(lower, "unexpected eof"), strings.Contains(lower, "eof"):
		return ReasonClosed, "连接被对端提前关闭（协议或密码不匹配）"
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
		return ReasonAuth, msgProxyAuth
	}
	if target != err {
		return ReasonOther, "请求失败: " + target.Error()
	}
	return ReasonOther, "请求失败: " + err.Error()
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

func isValidISO2Country(cc string) bool {
	return unlock.IsValidISO2Country(cc)
}

// detectLandingGeo 多源探测节点落地出口 IP 与 ISO-2 地区码。
// 单源超时取 latency.timeout_ms，总预算取单源的 4 倍（最多 4 个源依次回退），并夹在 [2s, 10s]：
// 让「把 latency.timeout_ms 调小以快速排空死节点」或「调大以适配慢落地」都真的生效。
func (r *Runner) detectLandingGeo(ctx context.Context, pClient *proxyclient.Client) (ip, country string) {
	perReq := 4 * time.Second
	if r.cfg != nil && r.cfg.Latency.TimeoutMS > 0 {
		perReq = config.LatencyTimeoutDuration(r.cfg.Latency.TimeoutMS)
	}
	// detectLandingGeo 的总预算最大只有 10 秒；先夹紧单次请求，避免
	// perReq*4 在异常超大 timeout_ms 下溢出。
	perReq = min(perReq, 10*time.Second)
	total := min(max(perReq*4, 2*time.Second), 10*time.Second)
	geoCtx, cancel := context.WithTimeout(ctx, total)
	defer cancel()
	cli := pClient.HTTPClient(perReq, 3)
	// IP 与地区必须来自同一个响应，并校验 IP 与 ISO-2 地区码合法性；部分结果只用于保留合法 IP，不拼接其他出口。
	accept := func(candidateIP, candidateCountry string) bool {
		candidateIP = strings.TrimSpace(candidateIP)
		if parsed, err := netip.ParseAddr(candidateIP); err == nil {
			candidateIP = parsed.Unmap().String()
		} else {
			candidateIP = ""
		}
		candidateCountry = strings.ToUpper(strings.TrimSpace(candidateCountry))
		if !isValidISO2Country(candidateCountry) {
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
		data, readErr := io.ReadAll(io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		// 读失败时 data 可能是半截，按「本来源无效」跳过，避免把截断内容当完整响应解析
		if readErr != nil || resp.StatusCode != http.StatusOK {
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
			data, readErr := io.ReadAll(io.LimitReader(resp.Body, 8192))
			_ = resp.Body.Close()
			var res struct {
				IP      string `json:"ip"`
				Country string `json:"country_code"`
			}
			if readErr == nil && resp.StatusCode == http.StatusOK && json.Unmarshal(data, &res) == nil && accept(res.IP, res.Country) {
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
			data, readErr := io.ReadAll(io.LimitReader(resp.Body, 8192))
			_ = resp.Body.Close()
			var res struct {
				Success bool   `json:"success"`
				Country string `json:"country_code"`
				IP      string `json:"ip"`
			}
			if readErr == nil && resp.StatusCode == http.StatusOK && json.Unmarshal(data, &res) == nil && res.Success && accept(res.IP, res.Country) {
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
	// 命中第几个测速源（1 起）与源总数；failedMs 是命中前在失败源上耗掉的毫秒数。
	// 只用于诊断链路，让"回退惩罚"和"节点间用了不同 CDN"这两件事可以被量出来。
	sourceIdx   int
	sourceCount int
	failedMs    float64
}

const (
	// 预热窗口保持 500ms：缩短它会让快节点落进"短稳态窗口"，实测数值反而低约 20%（噪声
	// 与真实差异混在一起、方向不稳定），所以不动这块，只加"读满目标窗口即停"的收尾。
	speedWarmupMinTime  = 500 * time.Millisecond
	speedWarmupMinBytes = 128 * 1024
	// 判定"稳态"至少要有 500ms 窗口（更短会被单个 TCP 窗口的抖动带偏）。这是门槛不是目标：
	// 把它抬到 1.5s 会把 13~20MB/s 的节点打回"含爬坡的整段平均"，实测数值反而低 22%。
	speedSteadyMinTime = 500 * time.Millisecond
	// 单个测速源跑不起来（750ms 内连预热需要的 128KB 都拿不到，即 <0.17MB/s）时
	// 直接放弃它去试下一个源，不再把单源预算耗满。回退链本身一个不少。
	speedHopelessSourceAfter = 750 * time.Millisecond
	// 目标测量窗口：读满 1.5s 即收尾，既拿到足够长的样本，也不把剩余预算下完。
	// 同一作业内对照（215 节点、3 条订阅、32 并发）：墙钟 -11%~-18%、测速阶段 -16%、
	// 流量 -15%；<2MB/s 的慢节点数值 +14%~+58%（不再被"含爬坡的 4s 截断窗口"压低）。
	speedSteadyTarget   = 1500 * time.Millisecond
	speedSteadyMinBytes = 256 * 1024
)

// errSteadyWindowReached 表示"目标测量窗口已读满"的主动收尾，和网络错误、
// 字节预算耗尽一样属于可接受的成功结束。
var errSteadyWindowReached = errors.New("speed: steady window reached")

func speedHeaderTimeout(timeout time.Duration) time.Duration {
	if timeout <= 0 {
		return 0
	}
	if timeout >= 6*time.Second {
		// 4s 会让"主源被屏蔽"的节点白等 4 秒才换源；3s 仍覆盖绝大多数代理的
		// 建连+响应头（实测整轮 -1s/节点级别的浪费，且不至于误杀慢源）。
		return 3 * time.Second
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
		if sr.sourceCount > 0 && sr.sourceIdx > 0 {
			meta = append(meta, fmt.Sprintf("源 %d/%d", sr.sourceIdx, sr.sourceCount))
		}
		if sr.failedMs >= 1000 {
			meta = append(meta, fmt.Sprintf("先失败 %.1fs", sr.failedMs/1000))
		}
		if sr.connectMs > 0 {
			meta = append(meta, fmt.Sprintf("启动等待 %.0fms", sr.connectMs))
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
	dlMB := r.cfg.SpeedTest.DownloadMB
	if dlMB > config.MaxSpeedDownloadMB {
		dlMB = config.MaxSpeedDownloadMB
	}
	maxBytes := int64(dlMB) * 1024 * 1024
	if maxBytes <= 0 {
		maxBytes = int64(config.DefaultConfig().SpeedTest.DownloadMB) * 1024 * 1024
	}
	timeoutSec := r.cfg.SpeedTest.TimeoutSec
	if timeoutSec > config.MaxSpeedTimeoutSec {
		timeoutSec = config.MaxSpeedTimeoutSec
	}
	timeout := time.Duration(timeoutSec) * time.Second
	streams := min(max(r.cfg.SpeedTest.Streams, 1), config.MaxSpeedStreams)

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
	var failedMs float64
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
			urlsLeft := len(urls) - i
			if urlsLeft == 2 {
				// 仅剩 1 个备用源时：保留兜底预算，防止主源 200 后慢速卡死耗光整个测速超时。
				reserve := min(max(timeout/3, headerTimeout), remaining/2)
				attemptTimeout = remaining - reserve
			} else if urlsLeft > 2 {
				// 多备用源时按剩余源数保底预留，避免 remaining/2 几何折半挤压尾源。
				share := remaining / time.Duration(urlsLeft)
				reserveEach := min(share, 2*time.Second)
				attemptTimeout = remaining - reserveEach*time.Duration(urlsLeft-1)
			}
			if attemptHeaderTimeout > attemptTimeout {
				attemptHeaderTimeout = attemptTimeout
			}
		}
		adjusted := adjustCloudflareBytesParam(dlURL, perStreamBytes)
		attemptStart := time.Now()
		res := r.tryDownloadStreamsDetailed(speedCtx, pClient, adjusted, perStreamBytes, streams, attemptTimeout, attemptHeaderTimeout)
		if res.ok {
			res.mbps = math.Round(res.mbps*100) / 100
			res.sourceIdx = i + 1
			res.sourceCount = len(urls)
			res.failedMs = failedMs
			return res
		}
		failedMs += float64(time.Since(attemptStart).Milliseconds())
	}
	return speedMeasureResult{}
}

// speedTestURLOrder 构造测速源尝试顺序：默认 [主测速源] + fallback_urls（去重）。
// random 为 true 时只随机选择首个源，其余源保持原来的主源/回退链顺序；
// 这样既能分散首次请求，又不会打乱后续源的回退语义。主源为空时同样适用。
func speedTestURLOrder(cfg config.SpeedTestConfig, shuffle func(n int, swap func(i, j int))) []string {
	urls := make([]string, 0, 1+len(cfg.FallbackURLs))
	seen := make(map[string]struct{}, 1+len(cfg.FallbackURLs))
	add := func(raw string) {
		u := strings.TrimSpace(raw)
		if u == "" {
			return
		}
		if _, exists := seen[u]; exists {
			return
		}
		seen[u] = struct{}{}
		urls = append(urls, u)
	}
	add(cfg.DownloadURL)
	for _, u := range cfg.FallbackURLs {
		add(u)
	}
	if cfg.RandomSpeedURL && len(urls) > 1 && shuffle != nil {
		original := append([]string(nil), urls...)
		shuffle(len(urls), func(i, j int) { urls[i], urls[j] = urls[j], urls[i] })
		first := urls[0]
		urls = urls[:1]
		for _, u := range original {
			if u != first {
				urls = append(urls, u)
			}
		}
	}
	return urls
}

// downloadStreamBudget 限制单次测速尝试读取的响应体字节数（不含协议开销，见 download_mb 说明）。
func downloadStreamBudget(maxBytes int64, streams int) (int, int64) {
	streams = min(max(streams, 1), config.MaxSpeedStreams)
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
	if perStreamBytes <= 0 || streams <= 0 {
		return speedMeasureResult{}
	}
	dlCtx := parentCtx
	cancel := func() {}
	ownDeadline := timeout > 0
	if ownDeadline {
		dlCtx, cancel = context.WithTimeout(parentCtx, timeout)
	}
	ownDeadlineExpired := func() bool {
		return ownDeadline && dlCtx.Err() == context.DeadlineExceeded && parentCtx.Err() == nil
	}
	// 先取消单源 dlCtx，再恢复外层 throttle ctx，确保限速等待立即唤醒且多流不互相覆写节点状态。
	restoreThrottle := func() {}
	if pClient != nil {
		restoreThrottle = pClient.BindThrottleContext(dlCtx)
	}
	defer func() {
		cancel()
		restoreThrottle()
	}()

	start := time.Now()

	type streamOutcome struct {
		bytes           int64
		firstBodyAt     time.Time
		wireAtFirstBody uint64
		finishedAt      time.Time
		wireAtFinish    uint64
		accepted        bool
	}
	outcomes := make([]streamOutcome, streams)

	var (
		copiedTotal           atomic.Int64
		sawOtherStreamTraffic atomic.Bool
		failedWithBytes       atomic.Bool
		wg                    sync.WaitGroup

		timingMu        sync.Mutex
		bodyStarted     bool
		bodyStart       time.Time
		wireAtBodyStart uint64

		warmDone        atomic.Bool
		warmStart       time.Time
		wireAtWarm      uint64
		copiedAtWarm    int64
		lastAcceptedEnd time.Time
		wireAtLastEnd   uint64

		// 看门狗：正文开始流动后 speedHopelessSourceAfter 内连 128KB 都吐不出来
		//（<0.17MB/s），放弃该源换下一个——这类源读满预算也凑不出稳态窗口。
		hopelessTimer *time.Timer
	)
	defer func() {
		if hopelessTimer != nil {
			hopelessTimer.Stop()
		}
	}()

	for streamIdx := range streams {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			outcome := streamOutcome{}
			defer func() {
				if outcome.finishedAt.IsZero() {
					outcome.finishedAt = time.Now()
				}
				outcome.wireAtFinish = pClient.BytesRead.Load()
				outcomes[idx] = outcome
			}()
			reqCtx, cancelReq := context.WithCancel(dlCtx)
			defer cancelReq()

			var gotHeader atomic.Bool
			var headerTimer *time.Timer
			if headerTimeout > 0 {
				headerTimer = time.AfterFunc(headerTimeout, func() {
					if !gotHeader.Load() {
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
			req.Header.Set("User-Agent", probeUserAgent)
			req.Header.Set("Accept-Encoding", "identity")

			resp, err := cli.Do(req)
			if err != nil {
				return
			}
			// 响应头已到达：立即停掉响应头超时器，正文嗅探与读取交由 dlCtx（attemptTimeout）约束。
			gotHeader.Store(true)
			if headerTimer != nil {
				headerTimer.Stop()
			}
			defer resp.Body.Close()
			if resp.StatusCode < 200 || resp.StatusCode >= 300 {
				sawOtherStreamTraffic.Store(true)
				return
			}
			// Limit the source before bufio can prefetch. Otherwise a small
			// per-stream budget can still be consumed by a 4 KiB reader buffer.
			reader := bufio.NewReader(io.LimitReader(resp.Body, perStreamBytes))
			if peekLen := int(min(perStreamBytes, 512)); peekLen > 0 {
				prefix, peekErr := reader.Peek(peekLen)
				if looksLikeHTMLResponse(prefix) {
					sawOtherStreamTraffic.Store(true)
					return
				}
				// Peek 的错误不能被忽略并继续当成功。EOF 且已有前缀可以交给
				// 下面的 Read 循环正式分类；意外 EOF/重置直接使该流失败。
				if peekErr != nil && !errors.Is(peekErr, io.EOF) {
					return
				}
			}

			limited := io.LimitReader(reader, perStreamBytes)
			buf := make([]byte, 64*1024)
			emptyReads := 0
			var readErr error
			for {
				nr, err := limited.Read(buf)
				readErr = err
				if nr > 0 {
					emptyReads = 0
					if outcome.bytes == 0 {
						outcome.firstBodyAt = time.Now()
						outcome.wireAtFirstBody = pClient.BytesRead.Load()
						// 排除 TCP/代理/TLS 握手、HTTP 响应头与 HTML 嗅探耗时，
						// 只从真正交付正文的首个块开始计时；零字节流不能影响体开始时间。
						timingMu.Lock()
						if !bodyStarted {
							bodyStarted = true
							bodyStart = outcome.firstBodyAt
							wireAtBodyStart = outcome.wireAtFirstBody
							// 看门狗只能在"正文开始流动"之后启动：建连与握手本身可能就要
							// 几百毫秒，从请求发起时刻计时会把正常节点误杀。
							if ownDeadline && hopelessTimer == nil {
								hopelessTimer = time.AfterFunc(speedHopelessSourceAfter, func() {
									if copiedTotal.Load() < speedWarmupMinBytes {
										cancel()
									}
								})
							}
						}
						timingMu.Unlock()
					}
					outcome.bytes += int64(nr)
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
						// 持续 0,nil 不是干净 EOF，也不应被当作完整下载。
						readErr = io.ErrNoProgress
						break
					}
				}
				if readErr == nil && warmDone.Load() {
					// 目标窗口已读满：主动收尾，避免把剩余预算全下载完再算平均。
					timingMu.Lock()
					ws := warmStart
					timingMu.Unlock()
					if !ws.IsZero() && time.Since(ws) >= speedSteadyTarget {
						readErr = errSteadyWindowReached
					}
				}
				if readErr != nil {
					break
				}
			}

			// 只有干净 EOF、达到字节预算、稳态窗口读满，或明确由本站 own timeout
			// 导致的截止才能接受该流。父级取消和普通网络超时/重置都不是成功证据。
			switch {
			case outcome.bytes >= perStreamBytes:
				outcome.accepted = outcome.bytes > 0
			case errors.Is(readErr, io.EOF):
				outcome.accepted = outcome.bytes > 0
			case errors.Is(readErr, errSteadyWindowReached):
				outcome.accepted = outcome.bytes > 0
			case readErr != nil && ownDeadlineExpired():
				outcome.accepted = outcome.bytes > 0
			}
			if !outcome.accepted && outcome.bytes > 0 {
				failedWithBytes.Store(true)
			}
		}(streamIdx)
	}

	wg.Wait()

	// 只汇总结束状态有效的流。失败流的字节不能进入分子，零字节/未完成流
	// 也不能通过 lastAcceptedEnd 把分母拉到自己的超时时刻。
	const minUsefulBytes = 32 * 1024
	var acceptedCount int
	var totalCopied int64
	var acceptedBodyStart time.Time
	var acceptedWireAtBodyStart uint64
	for _, outcome := range outcomes {
		if !outcome.accepted {
			continue
		}
		acceptedCount++
		totalCopied += outcome.bytes
		if acceptedBodyStart.IsZero() || outcome.firstBodyAt.Before(acceptedBodyStart) {
			acceptedBodyStart = outcome.firstBodyAt
			acceptedWireAtBodyStart = outcome.wireAtFirstBody
		}
		if outcome.finishedAt.After(lastAcceptedEnd) {
			lastAcceptedEnd = outcome.finishedAt
			wireAtLastEnd = outcome.wireAtFinish
		}
	}
	if acceptedCount == 0 || totalCopied < minUsefulBytes {
		return speedMeasureResult{}
	}
	bodyStart = acceptedBodyStart
	wireAtBodyStart = acceptedWireAtBodyStart

	end := lastAcceptedEnd
	if end.IsZero() {
		end = time.Now()
	}

	// 仅在单流且未见拒绝/额外流流量时使用底层线速字节差；多流或存在被拒流时改用已接受响应体字节数，防止旧连接或失败流污染吞吐。
	useWire := streams == 1 && !sawOtherStreamTraffic.Load() && wireAtLastEnd > wireAtBodyStart

	var (
		elapsed    time.Duration
		totalBytes uint64
		steady     bool
	)
	if !failedWithBytes.Load() && warmDone.Load() && end.Sub(warmStart) >= speedSteadyMinTime &&
		totalCopied >= copiedAtWarm && (totalCopied-copiedAtWarm) >= speedSteadyMinBytes {
		elapsed = end.Sub(warmStart)
		steady = true
		if useWire && wireAtLastEnd > wireAtWarm {
			totalBytes = wireAtLastEnd - wireAtWarm
		} else {
			totalBytes = uint64(totalCopied - copiedAtWarm)
		}
	} else {
		elapsed = end.Sub(bodyStart)
		if useWire {
			totalBytes = wireAtLastEnd - wireAtBodyStart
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
