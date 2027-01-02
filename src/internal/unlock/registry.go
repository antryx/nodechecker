package unlock

import (
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/andybalholm/brotli"
	"github.com/biter777/countries"

	"github.com/antryx/nodechecker/internal/config"
)

// Status 单个检测项的执行状态。
//
// IP 情报列只有两种结局：拿到原始值（RawValue，直接进单元格）或没拿到
// （错误 / 预算截断导致的跳过）。因此这里不再有「已解锁 / 已锁定」这类
// 二元判定状态，单元格也不会出现 √ / ×。
type Status uint8

const (
	StatusError   Status = iota // zero value：没拿到结论，按 - 输出
	StatusSkipped               // 预算截断等主动跳过，未发出请求
)

// Result 单个 IP 情报检测项的结果
type Result struct {
	PlatformID string
	ColumnName string
	Status     Status
	Note       string // 补充说明，如「预算截断」
	Evidence   string // 简短、非敏感的判断依据，不包含响应体或凭据
	Reason     string // 诊断原因分类，不改变 CSV 的输出值
	RawValue   string // 若非空（如「原生」「企业」「12%」），直接作为单元格文本输出
	Err        error
}

// FormatCell 把结果渲染成 CSV 单元格：有 RawValue 直接用它，
// 否则一律输出 "-"（没测出结论，不是「封了」）。
func (r Result) FormatCell() string {
	if r.RawValue != "" {
		return r.RawValue
	}
	return "-"
}

// Outcome 把检测结果归类为已获取 / 跳过 / 网络错误 / 未知，
// 供 -debug 诊断日志区分「证据不足」与「传输失败、已取消」，避免把网络抖动误判成情报结论。
func (r Result) Outcome() string {
	if r.RawValue != "" {
		if r.RawValue == "-" || r.RawValue == "未知" || r.RawValue == "未核全" {
			return "unknown"
		}
		return "observed"
	}
	switch r.Status {
	case StatusSkipped:
		return "skipped"
	default:
		if errors.Is(r.Err, context.Canceled) {
			return "skipped"
		}
		var netErr net.Error
		if errors.Is(r.Err, context.DeadlineExceeded) || errors.As(r.Err, &netErr) || errors.Is(r.Err, io.ErrUnexpectedEOF) {
			return "network_error"
		}
		return "unknown"
	}
}

// normalizeUncertainReason 把检测器的 Reason 与底层错误统一归并为
// timeout / challenge / request_error / insufficient_evidence 四类。
func normalizeUncertainReason(r Result) string {
	switch r.Reason {
	case "timeout":
		return "timeout"
	case "challenge", "rate_limited":
		return "challenge"
	case "request_error", "http_error":
		return "request_error"
	case "insufficient_evidence", "ip_source_conflict":
		return "insufficient_evidence"
	}
	if r.Err != nil {
		if errors.Is(r.Err, errIPIntelUnavailable) {
			return "request_error"
		}
		if errors.Is(r.Err, context.DeadlineExceeded) {
			return "timeout"
		}
		var netErr net.Error
		if errors.As(r.Err, &netErr) {
			if netErr.Timeout() {
				return "timeout"
			}
			return "request_error"
		}
		if errors.Is(r.Err, io.ErrUnexpectedEOF) || errors.Is(r.Err, io.EOF) ||
			errors.Is(r.Err, syscall.ECONNRESET) || errors.Is(r.Err, syscall.ECONNREFUSED) {
			return "request_error"
		}
		msg := strings.ToLower(r.Err.Error())
		for _, tok := range []string{"429", "too many requests", "rate limit", "403", "forbidden", "access denied", "just a moment", "cf_chl", "captcha", "robot", "verify to continue", "验证", "受限", "风控", "/login"} {
			if strings.Contains(msg, tok) {
				return "challenge"
			}
		}
		for _, tok := range []string{"timeout", "deadline exceeded", "超时"} {
			if strings.Contains(msg, tok) {
				return "timeout"
			}
		}
		for _, tok := range []string{"http ", "重定向", "redirect", "连接", "tls", "eof", "reset", "refused"} {
			if strings.Contains(msg, tok) {
				return "request_error"
			}
		}
	}
	return "insufficient_evidence"
}

// settleUncertainReason 给「既没拿到有效原始值、也不是主动跳过」的结果补一个可统计的 Reason，
// 让 -debug 能把「证据不足」与「传输失败 / 超时」分开统计。
func settleUncertainReason(res *Result, attemptExpired bool) {
	if res.Status == StatusSkipped {
		return
	}
	if res.RawValue != "" && res.RawValue != "-" && res.RawValue != "未知" {
		return
	}
	// 单平台时间窗耗尽而节点总预算仍存活时，即便底层把错误包成了非 Timeout 的 OpError，也应归为超时。
	if attemptExpired {
		switch res.Reason {
		case "", "request_error", "http_error":
			res.Reason = "timeout"
			return
		}
	}
	if res.Reason == "" {
		res.Reason = normalizeUncertainReason(*res)
	}
}

// PlatformDef 平台检测器定义
type PlatformDef struct {
	ID         string
	ColumnName string
	// Category 为 -list-platforms 的「所属分类」；当前只剩 IP 情报/Risk 一类。
	Category string
	Detect   func(ctx context.Context, env *SharedEnv) Result
}

const (
	// CategoryRisk 风险/归属类（IP 类型、核心归属、接入用途…）
	CategoryRisk = "Risk"
)

var (
	registryOrder []string
	registryMap   = make(map[string]PlatformDef)
	registryMu    sync.RWMutex
)

// Register 注册平台检测器
func Register(def PlatformDef) {
	registryMu.Lock()
	defer registryMu.Unlock()
	id := strings.ToLower(strings.TrimSpace(def.ID))
	def.ID = id
	if _, exists := registryMap[id]; !exists {
		registryOrder = append(registryOrder, id)
	}
	registryMap[id] = def
}

// GetPlatform 根据正式 ID 查询检测器（忽略大小写和首尾空白；不接受别名）。
func GetPlatform(id string) (PlatformDef, bool) {
	key := strings.ToLower(strings.TrimSpace(id))
	registryMu.RLock()
	defer registryMu.RUnlock()
	def, ok := registryMap[key]
	return def, ok
}

// AllPlatformIDs 按注册顺序返回全部公开平台 ID。
func AllPlatformIDs() []string {
	registryMu.RLock()
	defer registryMu.RUnlock()
	return append([]string(nil), registryOrder...)
}

// ActivePlatformIDs 返回实际生效的平台 ID 列表，是 -validate 摘要、启动参数行与 CSV 列的统一口径：
//   - enabled 为 false 时没有任何检测项；
//   - enabled 为 true 时原样返回用户列表（未知/重复项由 -validate 提示、运行时跳过）。
func ActivePlatformIDs(enabled bool, platforms []string) []string {
	if !enabled {
		return nil
	}
	return platforms
}

// AllPlatformDefs 返回所有公开内置平台详情（用于 -list-platforms 展示）。
func AllPlatformDefs() []PlatformDef {
	registryMu.RLock()
	defer registryMu.RUnlock()
	out := make([]PlatformDef, 0, len(registryOrder))
	for _, id := range registryOrder {
		out = append(out, registryMap[id])
	}
	return out
}

// SharedEnv 单节点内多个检测项共享的上下文：同一份出口 IP 画像只抓一次，5 个 ip_* 列共用。
type SharedEnv struct {
	BaseTransport  *http.Transport
	RootCtx        context.Context
	LandingIP      string
	LandingCountry string
	// IPApiURL ip-api.com 兼容端点（为空时使用默认明文 HTTP；"off" 关闭）
	IPApiURL string
	// IPHTTPSURL 免费 HTTPS 伴生查询端点（"off" 关闭；为空回退到 ipinfo.io 默认）
	IPHTTPSURL string

	ipProfileMu      sync.Mutex
	ipProfilePending chan struct{}
	ipProfileData    *IPProfile
}

// TraceFunc 情报检测逐项结果回调（用于崩溃日志 / 深度诊断记录每个平台的耗时与错误）
type TraceFunc func(result Result, elapsed time.Duration)

// RunAllTraced 并发跑完所有选中的 IP 情报平台：它们共用一次出口 IP 画像（一个信号量槽位、一次外部请求），
// 每完成一项即回调一次 trace，便于落盘诊断。
func RunAllTraced(ctx context.Context, env *SharedEnv, platformIDs []string, concurrent, timeoutSec, retries int, trace TraceFunc) map[string]Result {
	results := make(map[string]Result, len(platformIDs))
	if len(platformIDs) == 0 {
		return results
	}
	if concurrent <= 0 {
		concurrent = 8
	}
	if timeoutSec <= 0 {
		timeoutSec = 10
	} else if timeoutSec > config.MaxNodeTimeoutSec {
		timeoutSec = config.MaxNodeTimeoutSec
	}
	retries = normalizeUnlockRetries(retries)

	sem := make(chan struct{}, concurrent)
	var mu sync.Mutex
	var wg sync.WaitGroup
	seenRun := make(map[string]struct{}, len(platformIDs))
	var defs []PlatformDef

	for _, rawID := range platformIDs {
		def, ok := GetPlatform(rawID)
		if !ok {
			continue
		}
		if _, dup := seenRun[def.ID]; dup {
			continue
		}
		seenRun[def.ID] = struct{}{}
		defs = append(defs, def)
	}

	record := func(def PlatformDef, res Result, elapsed time.Duration) {
		res.PlatformID = def.ID
		res.ColumnName = def.ColumnName
		mu.Lock()
		results[def.ID] = res
		mu.Unlock()
		if trace != nil {
			trace(res, elapsed)
		}
	}

	timeout := time.Duration(timeoutSec) * time.Second
	if len(defs) > 0 {
		wg.Add(1)
		goSafe(func() {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				for _, def := range defs {
					record(def, Result{Status: StatusSkipped, Err: ctx.Err()}, 0)
				}
				return
			}
			defer func() { <-sem }()

			started := time.Now()
			attemptCtx, cancel := context.WithTimeout(ctx, timeout)
			prof := func() (p *IPProfile) {
				defer func() {
					if recovered := recover(); recovered != nil {
						reportSubtaskPanic(recovered)
						p = nil
					}
				}()
				return env.getOrFetchIPProfileWithRetries(attemptCtx, retries)
			}()
			attemptExpired := attemptCtx.Err() == context.DeadlineExceeded && ctx.Err() == nil
			fetchElapsed := time.Since(started)
			cancel()

			snapEnv := &SharedEnv{ipProfileData: prof}
			riskResults := make([]Result, len(defs))
			for i, def := range defs {
				riskResults[i] = func() (out Result) {
					defer func() {
						if recovered := recover(); recovered != nil {
							out = fmtErr(fmt.Errorf("IP 情报检测内部异常: %v", recovered))
						}
					}()
					if ctx.Err() != nil {
						return Result{Status: StatusSkipped, Err: ctx.Err()}
					}
					if prof == nil {
						return Result{RawValue: "-", Err: errIPIntelUnavailable}
					}
					return def.Detect(ctx, snapEnv)
				}()
			}
			// 默认风险项已在匿名/滥用证据中记录覆盖；若用户只选其他 IP 项或画像不可用，
			// 把同一画像的覆盖补到首个已执行项，不调用独立检测器或重复请求。
			hasCoverage := false
			for _, res := range riskResults {
				if strings.Contains(res.Evidence, "coverage=") {
					hasCoverage = true
					break
				}
			}
			if !hasCoverage && prof != nil {
				for i := range riskResults {
					if riskResults[i].Status != StatusSkipped {
						riskResults[i].Evidence = appendRiskCoverageEvidence(riskResults[i].Evidence, prof)
						break
					}
				}
			}
			for i, def := range defs {
				res := riskResults[i]
				settleUncertainReason(&res, attemptExpired)
				record(def, res, fetchElapsed)
			}
		})
	}

	wg.Wait()
	return results
}

// NewClient 基于当前节点连接池创建 HTTP 客户端（不设 Timeout，理由见下方注释）。
func (e *SharedEnv) NewClient(maxRedirects int) *http.Client {
	if maxRedirects < 0 {
		maxRedirects = 5
	}
	return &http.Client{
		Transport: e.BaseTransport,
		// 注意：这里刻意不设置 http.Client.Timeout。
		//
		// 原因：外层 RunAllTraced 已经用 unlock.timeout_sec 建立了 attemptCtx；
		// 检测器若再硬编码 10s/12s 的 Client.Timeout，两个时限取最小值，
		// 用户调大 timeout_sec 时会被硬编码值抢先超时。
		// http.Client.Timeout 是「整个请求的总时限」，会与 ctx 取最小值——
		// 于是用户把 timeout_sec 调大（如 20s）时，会被这里的 10s 抢先超时，
		// 配置静默失效。改为只依赖 ctx 超时后：
		//   · 默认情况行为不变（attemptCtx 仍是 timeout_sec，默认 10s）
		//   · 用户调大 timeout_sec 时能真正生效
		//   · 未包 ctx 超时的调用点仍受外层 ctx 保护
		Timeout: 0,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			// via includes the initial request. Allow exactly maxRedirects
			// redirects; stopping at >= would permit only maxRedirects-1.
			if len(via) > maxRedirects {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
}

func normalizeUnlockRetries(retries int) int {
	if retries < 0 {
		return 0
	}
	maxRetries := config.MaxUnlockRetries
	if int64(retries) > maxRetries {
		return int(maxRetries)
	}
	return retries
}

// defaultDesktopUA 与全仓统一的 Chrome 指纹保持一致（config.ChromeDesktopUA）。
const defaultDesktopUA = config.ChromeDesktopUA

// doRequestRead 发送 HTTP 请求并安全读取（自动解压 gzip/br 且限制最大读取字节数）
func doRequestRead(
	ctx context.Context,
	client *http.Client,
	method, targetURL string,
	headers map[string]string,
	reqBody io.Reader,
	maxBytes int64,
) (statusCode int, body []byte, finalURL string, err error) {
	statusCode, _, body, finalURL, err = doRequestReadHeaders(ctx, client, method, targetURL, headers, reqBody, maxBytes)
	return statusCode, body, finalURL, err
}

func doRequestReadHeaders(
	ctx context.Context,
	client *http.Client,
	method, targetURL string,
	headers map[string]string,
	reqBody io.Reader,
	maxBytes int64,
) (statusCode int, respHeader http.Header, body []byte, finalURL string, err error) {
	statusCode, respHeader, body, finalURL, _, err = doRequestReadHeadersTruncated(ctx, client, method, targetURL, headers, reqBody, maxBytes)
	return statusCode, respHeader, body, finalURL, err
}

func doRequestReadHeadersTruncated(
	ctx context.Context,
	client *http.Client,
	method, targetURL string,
	headers map[string]string,
	reqBody io.Reader,
	maxBytes int64,
) (statusCode int, respHeader http.Header, body []byte, finalURL string, truncated bool, err error) {
	if maxBytes <= 0 {
		maxBytes = 256 * 1024
	}
	req, err := http.NewRequestWithContext(ctx, method, targetURL, reqBody)
	if err != nil {
		return 0, nil, nil, "", false, err
	}
	req.Header.Set("User-Agent", defaultDesktopUA)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,application/json,*/*;q=0.8")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	req.Header.Set("Accept-Encoding", "gzip, br")
	for k, v := range headers {
		req.Header.Set(k, v)
	}

	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, nil, "", false, err
	}
	defer resp.Body.Close()

	respHeader = resp.Header.Clone()
	if resp.Request != nil && resp.Request.URL != nil {
		finalURL = resp.Request.URL.String()
	}

	var reader io.Reader = resp.Body
	switch strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Encoding"))) {
	case "gzip":
		gz, gzErr := gzip.NewReader(resp.Body)
		if gzErr != nil {
			return resp.StatusCode, respHeader, nil, finalURL, false, fmt.Errorf("gzip 解压失败: %w", gzErr)
		}
		defer gz.Close()
		reader = gz
	case "br":
		reader = brotli.NewReader(resp.Body)
	}

	// 多读 1 字节以准确区分“恰巧等于上限”与“响应被截断”。
	data, readErr := io.ReadAll(io.LimitReader(reader, maxBytes+1))
	if int64(len(data)) > maxBytes {
		truncated = true
		data = data[:maxBytes]
	}
	if readErr != nil && !errors.Is(readErr, io.EOF) {
		return resp.StatusCode, respHeader, data, finalURL, truncated, readErr
	}
	return resp.StatusCode, respHeader, data, finalURL, truncated, nil
}


// validISOAlpha2 要求代码精确等于 ISO 3166-1 alpha-2，排除 ByName 模糊别名
// （如 UK→GB、JA→JM、XX→None）与历史/非国家码（AN）。
func validISOAlpha2(cc string) bool {
	cc = strings.ToUpper(strings.TrimSpace(cc))
	if len(cc) != 2 || cc[0] < 'A' || cc[0] > 'Z' || cc[1] < 'A' || cc[1] > 'Z' || cc == "AN" || cc == "XX" {
		return false
	}
	c := countries.ByName(cc)
	return c != countries.Unknown && c.Alpha2() == cc
}

// IsValidISO2Country 供其他内部包复用同一份严格 ISO 3166-1 alpha-2 校验，
// 避免只检查两个字母而接受 ZZ 等未分配代码。
func IsValidISO2Country(cc string) bool {
	return validISOAlpha2(cc)
}


func fmtErr(err error) Result {
	return Result{Status: StatusError, Err: err}
}

// goSafe 启动一个带 recover 的子 goroutine。
//
// 情报探测器的主要工作发生在子 goroutine 里（并发拉第三方 API、解析完全不可信的 JSON），
// 主 goroutine 的 recover 覆盖不到它们：子 goroutine 一旦 panic，整个进程直接退出，
// 连 panic.txt / failed-nodes.log 都写不下。检测阶段的所有子 goroutine 都应通过它启动。
func goSafe(fn func()) {
	go func() {
		defer func() {
			if recovered := recover(); recovered != nil {
				reportSubtaskPanic(recovered)
			}
		}()
		fn()
	}()
}

// goSafeSend 用于「子 goroutine 计算 → 通过 channel 回传」的场景。
// 若只在 goroutine 里 recover，panic 时那条回传永远不来，父 goroutine 会永久阻塞在 <-ch 上
// （表现为整轮检测卡死，比崩溃更难排查）。因此这里保证：无论正常还是 panic，都恰好回传一次。
func goSafeSend[T any](ch chan<- T, zero T, fn func() T) {
	go func() {
		var out T
		func() {
			defer func() {
				if recovered := recover(); recovered != nil {
					reportSubtaskPanic(recovered)
					out = zero
				}
			}()
			out = fn()
		}()
		ch <- out
	}()
}

// reportSubtaskPanic 统一记录子 goroutine 的 panic：不当成进程崩溃，也不静默吞掉。
func reportSubtaskPanic(recovered any) {
	fmt.Fprintf(os.Stderr, "[警告] IP 情报检测子任务内部异常，已跳过该项: %v\n", recovered)
}
