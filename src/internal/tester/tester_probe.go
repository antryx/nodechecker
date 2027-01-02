package tester

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/antryx/nodechecker/internal/config"
	"github.com/antryx/nodechecker/internal/debuglog"
	"github.com/antryx/nodechecker/internal/preflight"
	"github.com/antryx/nodechecker/internal/proxyclient"
	"github.com/antryx/nodechecker/internal/unlock"
)

func isNonRetryableDeadError(cur NodeReport) bool {
	if cur.FailureKind == "parse" || cur.FailureKind == "budget" || cur.FailureKind == "cancelled" || cur.Truncated {
		return true
	}
	if cur.ErrorMsg == msgProxyAuth || cur.ErrorMsg == msgIPv6Disabled {
		return true
	}
	// 重测只对「可能自己恢复」的故障有意义：超时、连接重置、提前关闭。
	// 实测 65 次重测里 0 次转活、白花 77s 节点时间（docs/archive/optimization-review.md §3.4）；
	// DNS 无结果 / 拒绝连接 / TLS 握手失败 / QUIC 失败 / 认证失败都是确定性故障，重试必然重复同一结果。
	switch cur.FailureReason {
	case ReasonRefused, ReasonDNS, ReasonTLS, ReasonQUIC, ReasonAuth:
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

func isWeakUnlockResult(r unlock.Result) bool {
	if r.RawValue == "" {
		return true
	}
	return r.RawValue == "-" || r.RawValue == "未知" || r.RawValue == "未核全"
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

// hasHTTPResponse 只判断是否已经收到 HTTP 响应。非 2xx 不能作为可用延迟样本，
// 但它仍证明请求到达了 HTTP 层，后续应使用独立的落地、情报和测速证据，而不是直接判死。
// 拨号/代理握手失败等没有响应的错误仍由 StatusCode==0 表示，会走 skip_if_dead 的快速判死。
func hasHTTPResponse(code int) bool {
	return code != 0
}

// minFallbackProbeBudget 是发起备用探测所需的最小剩余预算。
// 首源已经耗光 latency.timeout_ms 时，备用探测只会把同一个超时白等第二遍
// （实测 221 个节点里有 60 个走到这条路，两次都失败、合计 183s，救回 0 个），
// 因此剩余不足这个值时直接判不可达；首源快速失败时剩余预算通常有几秒，第二意见照常保留。
const minFallbackProbeBudget = 500 * time.Millisecond

func (r *Runner) probeColdConnect(ctx context.Context, pClient *proxyclient.Client, rep *NodeReport) (bool, bool) {
	if errors.Is(ctx.Err(), context.Canceled) {
		rep.Alive = false
		rep.ErrorMsg = "任务已取消"
		rep.FailureKind = "cancelled"
		rep.FailureReason = ReasonNone
		return false, false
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
			return false, hasHTTPResponse(cold.StatusCode)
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
			return false, hasHTTPResponse(cold.StatusCode)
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
				return false, hasHTTPResponse(cold.StatusCode) || hasHTTPResponse(alt.StatusCode)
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
			return false, hasHTTPResponse(cold.StatusCode) || hasHTTPResponse(alt.StatusCode)
		}
	}

	// 单次冷启动样本的抖动远大于节点之间的真实差异（同节点同地址两次探测 p10~p90 = 0.38~1.82，
	// 见 docs/archive/optimization-review.md §3.18），因此按 latency.samples 再补采几次冷启动样本、取最小值：
	// 最小值最接近节点「最好可达延迟」，也天然抵抗排队/丢包造成的尖峰。
	if samples := r.cfg.Latency.Samples; samples > 1 && !errors.Is(ctx.Err(), context.Canceled) {
		sampleTimeout := latencySampleTimeout(ttfbMs, pingTimeout)
		best, bestMs, bestIdx, failed := pickBestColdSample(cold, ttfbMs, samples, sampleTimeout, func(timeout time.Duration) probeOutcome {
			// 每条样本都必须是冷启动：先断掉上一条样本留下的空闲连接（含代理隧道），
			// 否则复用 Keep-Alive 连接测到的只是「首包」，TTFB 会被压到真实值的零头。
			if pClient.Transport != nil {
				pClient.Transport.CloseIdleConnections()
			}
			return probeHTTPOnceTimed(ctx, httpCli, targetURL, timeout, true)
		})
		cold, ttfbMs = best, bestMs
		if r.debug {
			note := fmt.Sprintf("%d 次冷启动取最小", samples)
			if bestIdx > 0 {
				note += fmt.Sprintf("（第 %d 次最优）", bestIdx+1)
			}
			if failed > 0 {
				note += fmt.Sprintf("，%d 次补充采样未成功", failed)
			}
			rep.fallbackNote = appendNote(rep.fallbackNote, note)
		}
	}

	rep.Alive = true
	rep.TTFBMs = math.Round(ttfbMs)
	rep.ColdTiming = cold.Timing
	return true, false
}

// appendNote 用诊断链路的分隔符追加一段说明，避免各处重复判空。
func appendNote(existing, add string) string {
	if add == "" {
		return existing
	}
	if existing == "" {
		return add
	}
	return existing + "｜" + add
}

// latencySampleTimeout 是补充采样的单次超时：以首个样本耗时为基准放宽 3 倍，下限 1 秒，
// 上限仍是 latency.timeout_ms。补充样本只用于「取最小」，一次失败只是少一个候选，
// 不必为它把整个 pingTimeout 再等一遍。
func latencySampleTimeout(firstMs float64, pingTimeout time.Duration) time.Duration {
	if firstMs <= 0 {
		return pingTimeout
	}
	t := time.Duration(firstMs*3) * time.Millisecond
	if t < time.Second {
		t = time.Second
	}
	if pingTimeout > 0 && t > pingTimeout {
		t = pingTimeout
	}
	return t
}

// pickBestColdSample 在首个冷启动样本之外再取 samples-1 个补充样本，返回耗时最小的那个。
// 补充样本失败（超时 / 被探测地址限流）只计数，不改变已得结果，也不影响节点存活判定；
// 返回值 bestIdx 是最优样本的序号（0 表示首次采样即最小）。
func pickBestColdSample(first probeOutcome, firstMs float64, samples int, sampleTimeout time.Duration, probe func(time.Duration) probeOutcome) (probeOutcome, float64, int, int) {
	best, bestMs, bestIdx, failed := first, firstMs, 0, 0
	for i := 1; i < samples; i++ {
		next := probe(sampleTimeout)
		if !next.OK {
			failed++
			continue
		}
		if next.Ms < bestMs {
			best, bestMs, bestIdx = next, next.Ms, i
		}
	}
	return best, bestMs, bestIdx, failed
}

// probeHTTPOnceDetail 发一次探测请求，返回耗时 / 成功与否 / 失败原因（用于 -debug 诊断链路）
func probeHTTPOnceDetail(parentCtx context.Context, cli *http.Client, targetURL string, timeout time.Duration, traceTTFB bool) (float64, bool, string) {
	out := probeHTTPOnceTimed(parentCtx, cli, targetURL, timeout, traceTTFB)
	return out.Ms, out.OK, out.Err
}

// ProbeTiming 冷启动探测的分段耗时（毫秒，0 表示未捕获到该段）。
// 只有「冷启动」那一次探测有意义：延迟阶段每次采样前都会断掉空闲连接重新建连，
// 因此分段对应的是最优样本那一次的真实建连 / TLS / 首包，而不是复用连接后的读数。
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
	return probeHTTPOnceTimedOpts(parentCtx, cli, targetURL, timeout, traceTTFB)
}

func probeHTTPOnceTimedOpts(parentCtx context.Context, cli *http.Client, targetURL string, timeout time.Duration, traceTTFB bool) probeOutcome {
	start := time.Now()
	col := newTimingCollector(start)

	reqCtx, cancel := context.WithTimeout(parentCtx, timeout)
	defer cancel()
	if traceTTFB {
		reqCtx = httptrace.WithClientTrace(reqCtx, col.trace())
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
	return probeOutcome{StatusCode: statusCode, Ms: ms, OK: true, Timing: timing}
}
