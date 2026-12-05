package unlock

import (
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"os"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/andybalholm/brotli"
	"github.com/biter777/countries"
)

// Status 解锁检测状态
type Status uint8

const (
	StatusError Status = iota // zero value is unknown, never a definite restriction
	StatusLocked
	StatusUnlocked
	StatusSkipped
)

// Result 单平台解锁检测结果
type Result struct {
	PlatformID   string
	ColumnName   string
	Status       Status
	Region       string // 解锁地区码，如 US / SG / TW / USA
	Note         string // 补充说明，如 自制 / 无会员 / 仅网页
	Evidence     string // 简短、非敏感的判断依据，不包含响应体或凭据
	Reason       string // 诊断原因分类，不改变 CSV 的解锁状态
	RegionSource string // 地区证据来源
	RawValue     string // 若非空（如 IP 风险百分比 "12%"），直接作为单元格文本输出
	Err          error
}

// FormatCell 将检测结果格式化为表格/CSV 单元格字符串（如 "√"、"×"、"√(自制)"）
func (r Result) FormatCell(unlockedSym, lockedSym string) string {
	if r.RawValue != "" {
		return r.RawValue
	}
	if r.Status != StatusUnlocked && r.Status != StatusLocked {
		return "-" // 请求失败不是明确锁区
	}
	if r.Status != StatusUnlocked {
		return lockedSym
	}
	var sb strings.Builder
	sb.WriteString(unlockedSym)
	if r.Note != "" {
		sb.WriteByte('(')
		sb.WriteString(r.Note)
		sb.WriteByte(')')
	}
	return sb.String()
}

// Outcome 把检测结果归类为解锁 / 明确限制 / 已获取 / 跳过 / 网络错误 / 未知，
// 供 -debug 诊断日志区分「证据不足」与「传输失败、已取消」，避免把网络抖动误判成锁区。
func (r Result) Outcome() string {
	if r.RawValue != "" {
		if r.RawValue == "-" || r.RawValue == "未知" {
			return "unknown"
		}
		return "observed"
	}
	switch r.Status {
	case StatusUnlocked:
		return "unlocked"
	case StatusLocked:
		return "restricted"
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

// PlatformDef 平台检测器定义
type PlatformDef struct {
	ID         string
	ColumnName string
	// Category 为 -list-platforms 的「所属分类」：行为分类用常量 CategoryAI / CategoryRisk
	//（Risk 决定是否计入「全部媒体/AI 检测项」及默认列），其余为纯展示用的地区分组标签。
	Category string
	Detect   func(ctx context.Context, env *SharedEnv) Result
}

const (
	// CategoryRisk 风险/归属类（IP类型、核心归属…），非媒体解锁项
	CategoryRisk = "Risk"
	// CategoryAI AI 平台类（ChatGPT / Gemini 等）
	CategoryAI = "AI"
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

// GetPlatform 根据 ID 查询检测器（忽略大小写及常见别名）
func GetPlatform(id string) (PlatformDef, bool) {
	key := normalizePlatformAlias(id)
	registryMu.RLock()
	defer registryMu.RUnlock()
	def, ok := registryMap[key]
	return def, ok
}

// AllPlatformIDs 按注册顺序返回全部内置平台 ID
func AllPlatformIDs() []string {
	registryMu.RLock()
	defer registryMu.RUnlock()
	out := make([]string, len(registryOrder))
	copy(out, registryOrder)
	return out
}

// MediaPlatformIDs 返回所有「媒体解锁」类平台 ID（排除 Risk 风险/归属类），保持注册顺序
func MediaPlatformIDs() []string {
	registryMu.RLock()
	defer registryMu.RUnlock()
	out := make([]string, 0, len(registryOrder))
	for _, id := range registryOrder {
		if registryMap[id].Category == CategoryRisk {
			continue
		}
		out = append(out, id)
	}
	return out
}

// ActivePlatformIDs 返回实际生效的平台 ID 列表，是 -validate 摘要、启动参数行与 CSV 列的统一口径：
//   - enabled 为 false 时没有任何检测项；
//   - 未全开时原样返回用户列表（未知/重复项由 -validate 提示、运行时跳过）；
//   - 全开（enable_all_platforms / -all-platforms）只包含「媒体/AI」项，Risk 类（IP 归属）必须显式列出；
//     显式列出的项按原顺序追加在全开项之后，已在全开项中的不重复。
func ActivePlatformIDs(enabled, enableAll bool, platforms []string) []string {
	if !enabled {
		return nil
	}
	if !enableAll {
		return platforms
	}
	ids := MediaPlatformIDs()
	seen := make(map[string]struct{}, len(ids)+len(platforms))
	for _, id := range ids {
		seen[id] = struct{}{}
	}
	for _, id := range platforms {
		key := id
		if def, ok := GetPlatform(id); ok {
			key = def.ID
		}
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		ids = append(ids, id)
	}
	return ids
}

// AllPlatformDefs 返回所有内置平台详情（用于 -list-platforms 展示）
func AllPlatformDefs() []PlatformDef {
	registryMu.RLock()
	defer registryMu.RUnlock()
	out := make([]PlatformDef, 0, len(registryOrder))
	for _, id := range registryOrder {
		out = append(out, registryMap[id])
	}
	return out
}

func normalizePlatformAlias(id string) string {
	s := strings.ToLower(strings.TrimSpace(id))
	switch s {
	case "openai", "chatgpt":
		return "chatgpt_web"
	case "disney+", "disneyplus":
		return "disney"
	case "bilibili":
		return "bilibili_hkmctw"
	case "ip_type", "iptype", "ip_class":
		return "ip_usage"
	case "native", "broadcast", "attribution", "isp":
		return "ip_native"
	case "usage":
		return "ip_usage"
	case "badge", "badges", "ip_badge":
		return "ip_badges"
	default:
		return s
	}
}

// SharedEnv 单节点内多平台共享的检测上下文（避免重复请求 Google/OpenAI 公共探测页）
type SharedEnv struct {
	BaseTransport  *http.Transport
	RootCtx        context.Context
	LandingIP      string
	LandingCountry string
	// DistinguishNetflixOriginals 已弃用：没有任何检测器读取它，
	// 字段仅为回归测试确认该开关无效而保留，运行时不再赋值。
	// （Netflix 检测器现通过显式探针自制剧标题来分级「仅自制」，不依赖此开关。）
	DistinguishNetflixOriginals bool
	// IPApiURL ip-api.com 兼容端点（为空时回退到免费明文 HTTP 端点）
	IPApiURL string
	// IPHTTPSURL 免费 HTTPS 伴生查询端点（"off" 关闭；为空回退到 ipinfo.io 默认）
	IPHTTPSURL string

	googleOnce    sync.Once
	googleCountry string

	ipProfileMu      sync.Mutex
	ipProfilePending chan struct{}
	ipProfileData    *IPProfile

	browserOnce sync.Once
	browserRT   http.RoundTripper

	chatGPTMu      sync.Mutex
	chatGPTPending chan struct{}
	chatGPTLoc     string
}

// NewClient 基于当前节点连接池创建指定超时的 HTTP 客户端
func (e *SharedEnv) NewClient(timeout time.Duration, maxRedirects int) *http.Client {
	if maxRedirects <= 0 {
		maxRedirects = 5
	}
	return &http.Client{
		Transport: e.BaseTransport,
		// 注意：这里刻意不设置 http.Client.Timeout。
		//
		// 原因：调用方检测器普遍传入硬编码的 10s/12s，而外层
		// detectWithRetry 已经用 unlock.timeout_sec 建立了 attemptCtx。
		// http.Client.Timeout 是「整个请求的总时限」，会与 ctx 取最小值——
		// 于是用户把 timeout_sec 调大（如 20s）时，会被这里的 10s 抢先超时，
		// 配置静默失效。改为只依赖 ctx 超时后：
		//   · 默认情况行为不变（attemptCtx 仍是 timeout_sec，默认 10s）
		//   · 用户调大 timeout_sec 时能真正生效
		//   · 未包 ctx 超时的调用点（如 GetGoogleCountry）仍受外层 ctx 保护
		Timeout: 0,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxRedirects {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
}

var reGooglePoliciesAlpha3 = regexp.MustCompile(`\d,\d,200,"([A-Z]{3})"`)

// GetGoogleCountry 免风控获取 Google 识别的两位国家码（供 YouTube / Gemini 共享）
func (e *SharedEnv) GetGoogleCountry(ctx context.Context) string {
	e.googleOnce.Do(func() {
		cli := e.NewClient(8*time.Second, 5)
		_, body, _, err := doRequestRead(ctx, cli, http.MethodGet, "https://policies.google.com/terms?hl=en-US", nil, nil, 512*1024)
		if err != nil {
			return
		}
		if m := reGooglePoliciesAlpha3.FindSubmatch(body); len(m) > 1 {
			e.googleCountry = alpha3ToAlpha2(string(m[1]))
		}
	})
	return e.googleCountry
}

// GetChatGPTTraceLoc 获取访问 chatgpt.com 时 Cloudflare 边缘节点识别到的地区码
func (e *SharedEnv) GetChatGPTTraceLoc(ctx context.Context) string {
	for {
		e.chatGPTMu.Lock()
		if e.chatGPTLoc != "" {
			loc := e.chatGPTLoc
			e.chatGPTMu.Unlock()
			return loc
		}
		if pending := e.chatGPTPending; pending != nil {
			e.chatGPTMu.Unlock()
			select {
			case <-pending:
				continue
			case <-ctx.Done():
				return ""
			}
		}
		pending := make(chan struct{})
		e.chatGPTPending = pending
		e.chatGPTMu.Unlock()
		cli := e.NewClient(8*time.Second, 3)
		loc := fetchCFTraceLoc(ctx, cli, "https://chatgpt.com/cdn-cgi/trace")
		if ctx.Err() != nil || !validOpenAIRegion(loc) {
			loc = ""
		}
		e.chatGPTMu.Lock()
		if loc != "" {
			e.chatGPTLoc = loc
		}
		e.chatGPTPending = nil
		close(pending)
		e.chatGPTMu.Unlock()
		return loc
	}
}

// TraceFunc 解锁检测逐项结果回调（用于崩溃日志 / 深度诊断记录每个平台的耗时与错误）
type TraceFunc func(result Result, elapsed time.Duration)

// RunAllTraced 与 RunAll 相同，但每完成一个平台即回调一次 trace，便于落盘诊断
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
	}

	sem := make(chan struct{}, concurrent)
	var mu sync.Mutex
	var wg sync.WaitGroup
	seenRun := make(map[string]struct{}, len(platformIDs))

	for _, rawID := range platformIDs {
		def, ok := GetPlatform(rawID)
		if !ok {
			continue
		}
		if _, dup := seenRun[def.ID]; dup {
			continue
		}
		seenRun[def.ID] = struct{}{}
		wg.Add(1)
		go func(d PlatformDef) {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				res := Result{PlatformID: d.ID, ColumnName: d.ColumnName, Status: StatusSkipped, Err: ctx.Err()}
				mu.Lock()
				results[d.ID] = res
				mu.Unlock()
				if trace != nil {
					trace(res, 0)
				}
				return
			}
			defer func() { <-sem }()

			started := time.Now()
			res := detectSafely(ctx, d, env, time.Duration(timeoutSec)*time.Second, retries)
			elapsed := time.Since(started)
			res.PlatformID = d.ID
			res.ColumnName = d.ColumnName

			mu.Lock()
			results[d.ID] = res
			mu.Unlock()

			if trace != nil {
				trace(res, elapsed)
			}
		}(def)
	}

	wg.Wait()
	return results
}

// detectSafely 把单个检测器的 panic 限制在该输入行内，不能让一个出错的平台终止整轮检测。
func detectSafely(ctx context.Context, def PlatformDef, env *SharedEnv, timeout time.Duration, retries int) (result Result) {
	defer func() {
		if recovered := recover(); recovered != nil {
			result = fmtErr(fmt.Errorf("解锁检测内部异常: %v", recovered))
		}
	}()
	return detectWithRetry(ctx, def, env, timeout, retries)
}

func detectWithRetry(parentCtx context.Context, def PlatformDef, env *SharedEnv, timeout time.Duration, retries int) Result {
	var last Result
	attempts := max(retries+1, 1)

	for i := range attempts {
		if err := parentCtx.Err(); err != nil {
			return Result{Status: StatusSkipped, Err: err}
		}
		if i > 0 {
			backoff := time.Duration(i*250)*time.Millisecond + time.Duration(rand.IntN(250))*time.Millisecond
			select {
			case <-parentCtx.Done():
				return Result{Status: StatusSkipped, Err: parentCtx.Err()}
			case <-time.After(backoff):
			}
		}

		attemptCtx, cancel := context.WithTimeout(parentCtx, timeout)
		res := def.Detect(attemptCtx, env)
		cancel()

		last = res
		if res.Err == nil || !isTransientNetError(res.Err) {
			return res
		}
	}
	return last
}

func isTransientNetError(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) {
		return false
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, io.ErrUnexpectedEOF) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		return true
	}
	var sysErr *os.SyscallError
	if errors.As(err, &sysErr) {
		return errors.Is(sysErr.Err, syscall.ECONNRESET) ||
			errors.Is(sysErr.Err, syscall.EPIPE) ||
			errors.Is(sysErr.Err, syscall.ETIMEDOUT)
	}
	return false
}

const defaultDesktopUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

// doRequestRead 发送 HTTP 请求并安全读取（自动解压 gzip/br 且限制最大读取字节数）
func doRequestRead(
	ctx context.Context,
	client *http.Client,
	method, targetURL string,
	headers map[string]string,
	reqBody io.Reader,
	maxBytes int64,
) (statusCode int, body []byte, finalURL string, err error) {
	if maxBytes <= 0 {
		maxBytes = 256 * 1024
	}
	req, err := http.NewRequestWithContext(ctx, method, targetURL, reqBody)
	if err != nil {
		return 0, nil, "", err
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
		return 0, nil, "", err
	}
	defer resp.Body.Close()

	if resp.Request != nil && resp.Request.URL != nil {
		finalURL = resp.Request.URL.String()
	}

	var reader io.Reader = resp.Body
	switch strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Encoding"))) {
	case "gzip":
		gz, gzErr := gzip.NewReader(resp.Body)
		if gzErr == nil {
			defer gz.Close()
			reader = gz
		}
	case "br":
		reader = brotli.NewReader(resp.Body)
	}

	data, readErr := io.ReadAll(io.LimitReader(reader, maxBytes))
	if readErr != nil && !errors.Is(readErr, io.EOF) {
		return resp.StatusCode, data, finalURL, readErr
	}
	return resp.StatusCode, data, finalURL, nil
}

func fetchCFTraceLoc(ctx context.Context, client *http.Client, traceURL string) string {
	code, body, _, err := doRequestRead(ctx, client, http.MethodGet, traceURL, nil, nil, 16*1024)
	if err != nil || code != http.StatusOK {
		return ""
	}
	for _, line := range strings.Split(string(body), "\n") {
		if loc, ok := strings.CutPrefix(strings.TrimSpace(line), "loc="); ok && loc != "" {
			return strings.ToUpper(strings.TrimSpace(loc))
		}
	}
	return ""
}

func alpha3ToAlpha2(a3 string) string {
	a3 = strings.ToUpper(strings.TrimSpace(a3))
	c := countries.ByName(a3)
	if c == countries.Unknown {
		return a3
	}
	return c.Alpha2()
}

func alpha2ToAlpha3(a2 string) string {
	a2 = strings.ToUpper(strings.TrimSpace(a2))
	c := countries.ByName(a2)
	if c == countries.Unknown {
		return a2
	}
	return c.Alpha3()
}

func fmtUnlocked(region string) Result {
	return Result{Status: StatusUnlocked, Region: strings.ToUpper(strings.TrimSpace(region))}
}

func fmtLocked() Result {
	return Result{Status: StatusLocked}
}

func fmtLockedReason(reason, evidence string) Result {
	return Result{Status: StatusLocked, Reason: reason, Evidence: evidence}
}

func fmtErr(err error) Result {
	return Result{Status: StatusError, Err: err}
}
