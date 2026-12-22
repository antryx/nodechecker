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
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/andybalholm/brotli"
	"github.com/biter777/countries"

	"github.com/antryx/nodechecker/internal/config"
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
	PageRegion   string // 诊断用：页面自报地区码（仅写入 trace，不参与 CSV 输出）
	RawValue     string // 若非空（如 IP 风险百分比 "12%"），直接作为单元格文本输出
	AllowEmpty   bool   // 为 true 时允许 RawValue=="" 原样导出为空单元格（如可选元数据），不转成 "-"
	Err          error
}

// FormatCellWithRegion 在 showRegion 为 true 时，对「解锁且地区来自平台访问者证据」的结果
// 在符号与括号备注之后追加严格 ISO-2 国家码（如 "√ US"、"√(无会员) DE"）。
// "地区支持"、"风控未验证" 是诊断信息，不作为 CSV 单元格备注输出；
// "仅自制" 是 Netflix 是否只能使用自有片单的实质限定，必须保留在单元格中。
// × / - / RawValue（如 IP 风险列）以及无独立访问者地区来源的结果保持不变。
func (r Result) FormatCellWithRegion(showRegion bool) string {
	if r.RawValue != "" || r.AllowEmpty {
		return r.RawValue
	}
	switch r.Status {
	case StatusUnlocked:
		// 继续走下方 √ 组装
	case StatusLocked:
		return "×"
	default:
		return "-" // 请求失败 / 未测不是明确锁区
	}
	var sb strings.Builder
	sb.WriteString("√")
	note := r.Note
	if note == "地区支持" || note == "风控未验证" {
		note = ""
	}
	if note != "" {
		sb.WriteByte('(')
		sb.WriteString(note)
		sb.WriteByte(')')
	}
	if showRegion {
		if cc := r.csvViewerRegion(); cc != "" {
			sb.WriteByte(' ')
			sb.WriteString(cc)
		}
	}
	return sb.String()
}

// csvViewerRegion 仅接受「平台响应直接给出访问者国家」的来源，并归一为严格 ISO-2：
//   - 接受：OpenAI 合规接口与 ChatGPT 服务边缘、Claude bootstrap statsig / 服务边缘、Gemini 页面政策地区（ISO-3 精确转 ISO-2）、
//     Netflix 页面请求国家或同源地区 URL、Disney+ BAM 匿名设备会话自报国家（含同次签发的匿名授权）。
//   - 排除：未注明来源的历史结果、旧版 Claude API 落地国（anthropic_api）、
//     UK/XX/AN/LAX 等非严格 ISO 码。
func (r Result) csvViewerRegion() string {
	switch r.RegionSource {
	case "openai_compliance", "chatgpt_trace",
		"claude_bootstrap", "claude_trace",
		"gemini_page",
		"netflix_request_country", "netflix_country_name",
		"netflix_originating_url", "netflix_final_url", "netflix_redirect",
		"disney_bam_session", "disney_bam_session+pub", "disney_bam_session+web", "disney_bam_session+pub+web":
	default:
		return ""
	}
	raw := strings.ToUpper(strings.TrimSpace(r.Region))
	if validISOAlpha2(raw) {
		return raw
	}
	return alpha3ToAlpha2(raw)
}

// Outcome 把检测结果归类为解锁 / 明确限制 / 已获取 / 跳过 / 网络错误 / 未知，
// 供 -debug 诊断日志区分「证据不足」与「传输失败、已取消」，避免把网络抖动误判成锁区。
func (r Result) Outcome() string {
	if r.RawValue != "" {
		if r.RawValue == "-" || r.RawValue == "未知" || r.RawValue == "未核全" {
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

// UncertainCategory 把「未确认」（既非明确解锁也非明确锁区）的结果归为稳定的短标签：
// 超时 / 风控 / 请求失败 / 证据不足。已确认（√ / × / 有效值）或已取消返回空串。
func (r Result) UncertainCategory() string {
	if r.Status == StatusUnlocked || r.Status == StatusLocked || r.Status == StatusSkipped {
		return ""
	}
	if r.RawValue != "" && r.RawValue != "-" && r.RawValue != "未知" && r.RawValue != "未核全" {
		return ""
	}
	if errors.Is(r.Err, context.Canceled) {
		return ""
	}
	switch normalizeUncertainReason(r) {
	case "timeout":
		return "超时"
	case "challenge":
		return "风控"
	case "request_error":
		return "请求失败"
	default:
		return "证据不足"
	}
}

// normalizeUncertainReason 把各检测器的 snake_case Reason 与底层错误统一归并为
// timeout / challenge / request_error / insufficient_evidence 四类。
func normalizeUncertainReason(r Result) string {
	switch r.Reason {
	case "timeout", "session_timeout":
		return "timeout"
	case "challenge", "bot_detected", "forbidden_ambiguous", "api_forbidden_ambiguous", "rate_limited", "challenge_or_forbidden", "soft_block_shell":
		return "challenge"
	case "request_error", "http_error", "foreign_redirect", "session_request_error", "session_foreign_redirect":
		return "request_error"
	case "insufficient_evidence", "ip_source_conflict", "login_wall", "no_region", "invalid_region", "invalid_state", "empty_scope", "truncated_state",
		"suspect_region", "region_conflict", "region_ambiguous", "contradictory_pages", "contradictory_flags", "missing_flags",
		"static_region", "static_region_inconclusive", "missing_country", "session_unverified",
		"catalog_unavailable", "entitlement_unverified", "no_stream", "scope_mismatch", "invalid_response", "business_error",
		"consent_redirect", "signin_redirect", "country_unverified", "client_auth_error", "coming_soon":
		// 已明确归为证据不足的原因不再落入错误文案子串兜底，避免「可验证」「/login」「受限」
		// 等描述词被误判成风控。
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

// settleUncertainReason 给「既没判定成解锁/锁定/跳过，也没有有效原始值」的结果补一个可统计的 Reason。
// 并发批次（detectAllRisk）与逐平台重试两条路径共用，避免同一套归并规则写两遍后各自漂移。
func settleUncertainReason(res *Result, attemptExpired bool) {
	if res.Status == StatusUnlocked || res.Status == StatusLocked || res.Status == StatusSkipped {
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
	// Category 为 -list-platforms 的「所属分类」：行为分类用常量 CategoryAI / CategoryRisk
	//（Risk 决定是否计入「全部媒体/AI 检测项」及默认列），其余为纯展示用的地区分组标签。
	Category string
	// OptionalBlank 表示节点不可达或缺失结果时 CSV 导出留空而非填 "-"（如可选元数据列）。
	OptionalBlank bool
	// Hidden 仅从公开平台清单中隐藏；仍可用正式 ID 显式启用。
	Hidden bool
	Detect func(ctx context.Context, env *SharedEnv) Result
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

// GetPlatform 根据正式 ID 查询检测器（忽略大小写和首尾空白；不接受别名）。
func GetPlatform(id string) (PlatformDef, bool) {
	key := strings.ToLower(strings.TrimSpace(id))
	registryMu.RLock()
	defer registryMu.RUnlock()
	def, ok := registryMap[key]
	return def, ok
}

// AllPlatformIDs 按注册顺序返回全部公开平台 ID；隐藏项只可通过正式 ID 显式查找。
func AllPlatformIDs() []string {
	registryMu.RLock()
	defer registryMu.RUnlock()
	out := make([]string, 0, len(registryOrder))
	for _, id := range registryOrder {
		if !registryMap[id].Hidden {
			out = append(out, id)
		}
	}
	return out
}

// MediaPlatformIDs 返回所有公开「媒体解锁」类平台 ID（排除 Risk 风险/归属类），保持注册顺序。
func MediaPlatformIDs() []string {
	registryMu.RLock()
	defer registryMu.RUnlock()
	out := make([]string, 0, len(registryOrder))
	for _, id := range registryOrder {
		def := registryMap[id]
		if def.Hidden || def.Category == CategoryRisk {
			continue
		}
		out = append(out, id)
	}
	return out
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
		def := registryMap[id]
		if !def.Hidden {
			out = append(out, def)
		}
	}
	return out
}

// SharedEnv 单节点内多平台共享的检测上下文（避免重复请求 Google/OpenAI 公共探测页）
type SharedEnv struct {
	BaseTransport  *http.Transport
	RootCtx        context.Context
	LandingIP      string
	LandingCountry string
	// IPApiURL ip-api.com 兼容端点（为空时使用默认明文 HTTP；"off" 关闭）
	IPApiURL string
	// IPHTTPSURL 免费 HTTPS 伴生查询端点（"off" 关闭；为空回退到 ipinfo.io 默认）
	IPHTTPSURL string

	googleMu       sync.Mutex
	googlePending  chan struct{}
	googleCountry  string
	googleAlpha3   string
	googleMatches  int
	googleDistinct int

	ipProfileMu      sync.Mutex
	ipProfilePending chan struct{}
	ipProfileData    *IPProfile

	browserOnce sync.Once
	browserRT   http.RoundTripper

	chatGPTMu      sync.Mutex
	chatGPTPending chan struct{}
	chatGPTLoc     string

	chatGPTRegionMu      sync.Mutex
	chatGPTRegionPending chan struct{}
	chatGPTRegionDone    bool
	chatGPTRegionData    chatGPTRegionEvidence

	chatGPTWebMu      sync.Mutex
	chatGPTWebPending chan struct{}
	chatGPTWebDone    bool
	chatGPTWebData    chatGPTWebEvidence
}

// NewClient 基于当前节点连接池创建 HTTP 客户端（不设 Timeout，理由见下方注释）。
// maxRedirects == 0 表示禁止跟随重定向；maxRedirects < 0 使用默认值 5。
func (e *SharedEnv) NewClient(maxRedirects int) *http.Client {
	if maxRedirects < 0 {
		maxRedirects = 5
	}
	return &http.Client{
		Transport: e.BaseTransport,
		// 注意：这里刻意不设置 http.Client.Timeout。
		//
		// 原因：外层 detectWithRetry 已经用 unlock.timeout_sec 建立了
		// attemptCtx；检测器若再硬编码 10s/12s 的 Client.Timeout，两个
		// 时限取最小值，用户调大 timeout_sec 时会被硬编码值抢先超时。
		// http.Client.Timeout 是「整个请求的总时限」，会与 ctx 取最小值——
		// 于是用户把 timeout_sec 调大（如 20s）时，会被这里的 10s 抢先超时，
		// 配置静默失效。改为只依赖 ctx 超时后：
		//   · 默认情况行为不变（attemptCtx 仍是 timeout_sec，默认 10s）
		//   · 用户调大 timeout_sec 时能真正生效
		//   · 未包 ctx 超时的调用点（如 GetGoogleCountry）仍受外层 ctx 保护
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

var reGooglePoliciesAlpha3 = regexp.MustCompile(`\d,\d,200,\\?"([A-Z]{3})\\?"`)

type googleGeoEvidence struct {
	alpha2   string
	alpha3   string
	matches  int
	distinct int
}

// GetGoogleCountry 免风控获取 Google 识别的两位国家码（供 Gemini 使用）。
func (e *SharedEnv) GetGoogleCountry(ctx context.Context) string {
	ev, _ := e.getGoogleCountryEvidence(ctx)
	return ev.alpha2
}

// getGoogleCountryEvidence 单飞读取 policies.google.com 的 OneGoogle 国家字段。
// 与 sync.Once 不同：传输失败、缺少有效字段或出现多个不同有效国家码时不缓存，
// 避免一次抖动让该节点后续所有重试与其他平台永久失去 Google 自识别国家。
// 出现多个不同有效 ISO-3 时不盲取第一个（防止静态表/多组件数据被当作出口国家）。
func (e *SharedEnv) getGoogleCountryEvidence(ctx context.Context) (googleGeoEvidence, error) {
	for {
		e.googleMu.Lock()
		if e.googleCountry != "" {
			ev := googleGeoEvidence{alpha2: e.googleCountry, alpha3: e.googleAlpha3, matches: e.googleMatches, distinct: e.googleDistinct}
			e.googleMu.Unlock()
			return ev, nil
		}
		if pending := e.googlePending; pending != nil {
			e.googleMu.Unlock()
			select {
			case <-pending:
				continue
			case <-ctx.Done():
				return googleGeoEvidence{}, ctx.Err()
			}
		}
		pending := make(chan struct{})
		e.googlePending = pending
		e.googleMu.Unlock()

		// 使用桌面浏览器 TLS 指纹，减少部分出口下标准 Go TLS 失败而浏览器指纹成功（200）的差异。
		cli := e.NewBrowserClient(3)
		code, body, finalURL, err := doRequestRead(ctx, cli, http.MethodGet, "https://policies.google.com/terms?hl=en-US", nil, nil, 512*1024)
		ev := googleGeoEvidence{}
		var geoErr error
		switch {
		case err != nil:
			geoErr = err
		case code != http.StatusOK:
			geoErr = fmt.Errorf("Google policies HTTP %d", code)
		default:
			if u, parseErr := url.Parse(finalURL); parseErr != nil {
				geoErr = fmt.Errorf("Google policies 最终地址无效")
			} else if host := strings.ToLower(u.Hostname()); host != "policies.google.com" {
				geoErr = fmt.Errorf("Google policies 跳转到非预期主机")
			}
			if geoErr == nil {
				seen := make(map[string]bool, 2)
				first := ""
				for _, m := range reGooglePoliciesAlpha3.FindAllSubmatch(body, -1) {
					a3 := string(m[1])
					if _, ok := exactISOAlpha3(a3); !ok {
						continue
					}
					ev.matches++
					if !seen[a3] {
						seen[a3] = true
						if first == "" {
							first = a3
						}
					}
				}
				ev.distinct = len(seen)
				switch {
				case ev.distinct == 1:
					c, _ := exactISOAlpha3(first)
					ev.alpha3, ev.alpha2 = first, c.Alpha2()
				case ev.distinct > 1:
					geoErr = fmt.Errorf("Google policies 国家字段存在 %d 个不同有效代码", ev.distinct)
				default:
					geoErr = fmt.Errorf("Google policies 缺少有效国家字段")
				}
			}
		}
		if ctx.Err() != nil {
			ev.alpha2, ev.alpha3 = "", ""
			if geoErr == nil {
				geoErr = ctx.Err()
			}
		}

		e.googleMu.Lock()
		if ev.alpha2 != "" {
			e.googleCountry = ev.alpha2
			e.googleAlpha3 = ev.alpha3
			e.googleMatches = ev.matches
			e.googleDistinct = ev.distinct
		}
		e.googlePending = nil
		close(pending)
		e.googleMu.Unlock()
		return ev, geoErr
	}
}

// GetChatGPTTraceLoc 获取访问 chatgpt.com 时 Cloudflare 边缘节点识别到的地区码
func (e *SharedEnv) GetChatGPTTraceLoc(ctx context.Context) string {
	loc, _ := e.getChatGPTTrace(ctx)
	return loc
}

// getChatGPTTrace 额外返回失败原因：合规接口只给 Cookie 配置、必须依赖 trace 取国家时，
// 拨号重置/超时应按网络错误重试与归类，不能被吞成「证据不足」。
// 仅缓存成功且有效的国家码；失败或占位码（如 XX）留给后续调用重试。
func (e *SharedEnv) getChatGPTTrace(ctx context.Context) (string, error) {
	for {
		e.chatGPTMu.Lock()
		if e.chatGPTLoc != "" {
			loc := e.chatGPTLoc
			e.chatGPTMu.Unlock()
			return loc, nil
		}
		if pending := e.chatGPTPending; pending != nil {
			e.chatGPTMu.Unlock()
			select {
			case <-pending:
				continue
			case <-ctx.Done():
				return "", ctx.Err()
			}
		}
		pending := make(chan struct{})
		e.chatGPTPending = pending
		e.chatGPTMu.Unlock()

		cli := e.NewClient(3)
		code, body, finalURL, err := doRequestRead(ctx, cli, http.MethodGet, "https://chatgpt.com/cdn-cgi/trace", nil, nil, 16*1024)
		loc := ""
		var traceErr error
		switch {
		case err != nil:
			traceErr = err
		case code != http.StatusOK:
			traceErr = fmt.Errorf("ChatGPT 服务边缘 trace HTTP %d", code)
		case !isChatGPTTraceResponseURL(finalURL):
			traceErr = fmt.Errorf("ChatGPT 服务边缘 trace 重定向到非预期主机")
		default:
			loc = parseCFTraceLoc(body)
			if !validOpenAIRegion(loc) {
				// 200 但缺少 loc 或为占位码（XX / T1）：属于确实无有效国家证据，不是传输失败。
				loc = ""
			}
		}
		if ctx.Err() != nil {
			loc = ""
			if traceErr == nil {
				traceErr = ctx.Err()
			}
		}

		e.chatGPTMu.Lock()
		if loc != "" {
			e.chatGPTLoc = loc
		}
		e.chatGPTPending = nil
		close(pending)
		e.chatGPTMu.Unlock()
		return loc, traceErr
	}
}

// TraceFunc 解锁检测逐项结果回调（用于崩溃日志 / 深度诊断记录每个平台的耗时与错误）
type TraceFunc func(result Result, elapsed time.Duration)

// isBuiltinIPProfilePlatform 标记共用单次 getOrFetchIPProfile 的内置 IP 情报列。
// RunAllTraced 将它们合并到同一个信号量槽位中，避免多个 IP 列同时占用 unlock.concurrent 阻塞媒体/AI 探测。
func isBuiltinIPProfilePlatform(id string) bool {
	switch id {
	case "ip_native", "ip_usage", "ip_subnet", "ip_anon", "ip_abuse", "ip_coverage", "ip_asn":
		return true
	default:
		return false
	}
}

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
	} else if timeoutSec > config.MaxNodeTimeoutSec {
		timeoutSec = config.MaxNodeTimeoutSec
	}
	retries = normalizeUnlockRetries(retries)

	sem := make(chan struct{}, concurrent)
	var mu sync.Mutex
	var wg sync.WaitGroup
	seenRun := make(map[string]struct{}, len(platformIDs))
	var (
		mediaDefs []PlatformDef
		riskDefs  []PlatformDef
	)

	for _, rawID := range platformIDs {
		def, ok := GetPlatform(rawID)
		if !ok {
			continue
		}
		if _, dup := seenRun[def.ID]; dup {
			continue
		}
		seenRun[def.ID] = struct{}{}
		if isBuiltinIPProfilePlatform(def.ID) {
			riskDefs = append(riskDefs, def)
		} else {
			mediaDefs = append(mediaDefs, def)
		}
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
	for _, def := range mediaDefs {
		def := def
		wg.Add(1)
		goSafe(func() {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				record(def, Result{Status: StatusSkipped, Err: ctx.Err()}, 0)
				return
			}
			defer func() { <-sem }()

			started := time.Now()
			res := detectSafely(ctx, def, env, timeout, retries)
			record(def, res, time.Since(started))
		})
	}

	if len(riskDefs) > 0 {
		wg.Add(1)
		goSafe(func() {
			defer wg.Done()
			select {
			case sem <- struct{}{}:
			case <-ctx.Done():
				for _, def := range riskDefs {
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
			riskResults := make([]Result, len(riskDefs))
			for i, def := range riskDefs {
				riskResults[i] = func() (out Result) {
					defer func() {
						if recovered := recover(); recovered != nil {
							out = fmtErr(fmt.Errorf("解锁检测内部异常: %v", recovered))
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
			for i, def := range riskDefs {
				res := riskResults[i]
				settleUncertainReason(&res, attemptExpired)
				record(def, res, fetchElapsed)
			}
		})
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

// maxTimeoutRetries 限制整轮单平台超时后的重试次数：单次耗尽完整 timeout（默认 10s）后再连续重试 2 次会拖出 31s 长尾，
// 对快失败（ECONNRESET/EOF）仍保留完整 retries 预算。
const maxTimeoutRetries = 1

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

func markRetryCancelled(last Result) Result {
	const note = "重试未开始：父级已取消"
	if last.Note == "" {
		last.Note = note
	} else if !strings.Contains(last.Note, note) {
		last.Note += "；" + note
	}
	return last
}

func detectWithRetry(parentCtx context.Context, def PlatformDef, env *SharedEnv, timeout time.Duration, retries int) Result {
	var last Result
	retries = normalizeUnlockRetries(retries)
	attempts := max(retries+1, 1)
	timeoutRetries := 0

	for i := range attempts {
		if err := parentCtx.Err(); err != nil {
			if i > 0 && last.Err != nil {
				return markRetryCancelled(last)
			}
			return Result{Status: StatusSkipped, Err: err}
		}
		if i > 0 {
			backoff := time.Duration(i)*250*time.Millisecond + time.Duration(rand.IntN(250))*time.Millisecond
			select {
			case <-parentCtx.Done():
				if last.Err != nil {
					return markRetryCancelled(last)
				}
				return Result{Status: StatusSkipped, Err: parentCtx.Err()}
			case <-time.After(backoff):
			}
		}

		var res Result
		var attemptExpired bool
		func() {
			attemptCtx, cancel := context.WithTimeout(parentCtx, timeout)
			defer cancel()
			res = def.Detect(attemptCtx, env)
			attemptExpired = attemptCtx.Err() == context.DeadlineExceeded && parentCtx.Err() == nil
		}()

		settleUncertainReason(&res, attemptExpired)

		last = res
		if res.Err == nil || !isTransientNetError(res.Err) {
			return res
		}
		if attemptExpired || errors.Is(res.Err, context.DeadlineExceeded) {
			timeoutRetries++
			if timeoutRetries > maxTimeoutRetries {
				return res
			}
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

const defaultDesktopUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/133.0.0.0 Safari/537.36"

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

func fetchCFTraceLoc(ctx context.Context, client *http.Client, traceURL string) string {
	code, body, _, err := doRequestRead(ctx, client, http.MethodGet, traceURL, nil, nil, 16*1024)
	if err != nil || code != http.StatusOK {
		return ""
	}
	return parseCFTraceLoc(body)
}

func parseCFTraceLoc(body []byte) string {
	for _, line := range strings.Split(string(body), "\n") {
		if loc, ok := strings.CutPrefix(strings.TrimSpace(line), "loc="); ok && loc != "" {
			return strings.ToUpper(strings.TrimSpace(loc))
		}
	}
	return ""
}

// isExpectedHTTPSResponseURL ensures that a redirect cannot turn an arbitrary
// response into evidence for a different origin. Userinfo and non-default ports
// are rejected as well, so lookalike hosts cannot impersonate the endpoint.
func isExpectedHTTPSResponseURL(raw, hostname string) bool {
	u, err := url.Parse(raw)
	if err != nil || u == nil || u.User != nil {
		return false
	}
	port := u.Port()
	return strings.EqualFold(u.Scheme, "https") &&
		strings.EqualFold(u.Hostname(), hostname) &&
		(port == "" || port == "443")
}

// isChatGPTTraceResponseURL ensures that a redirect cannot turn an arbitrary
// response into Cloudflare region evidence for chatgpt.com.
func isChatGPTTraceResponseURL(raw string) bool {
	return isExpectedHTTPSResponseURL(raw, "chatgpt.com")
}

func isChatGPTComplianceResponseURL(raw string) bool {
	return isExpectedHTTPSResponseURL(raw, "api.openai.com")
}

// orNone 与 orDash 为结构化诊断字段提供稳定占位符；媒体检测器共用。
func orNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}

func orDash(cc string) string {
	if validISOAlpha2(cc) {
		return strings.ToUpper(cc)
	}
	return "-"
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

func exactISOAlpha3(a3 string) (countries.CountryCode, bool) {
	a3 = strings.ToUpper(strings.TrimSpace(a3))
	if len(a3) != 3 || a3[0] < 'A' || a3[0] > 'Z' || a3[1] < 'A' || a3[1] > 'Z' || a3[2] < 'A' || a3[2] > 'Z' {
		return countries.Unknown, false
	}
	c := countries.ByName(a3)
	if c == countries.Unknown || c.Alpha3() != a3 || c.Alpha2() == "XX" {
		return countries.Unknown, false
	}
	return c, true
}

func alpha3ToAlpha2(a3 string) string {
	if c, ok := exactISOAlpha3(a3); ok {
		return c.Alpha2()
	}
	return ""
}

// sizeBucket 安全诊断用的读取/偏移字节档（固定枚举，不暴露原始长度或正文）。
func sizeBucket(n int) string {
	switch {
	case n < 0:
		return "none"
	case n < 64*1024:
		return "lt64k"
	case n < 128*1024:
		return "lt128k"
	case n < 256*1024:
		return "lt256k"
	case n < 512*1024:
		return "lt512k"
	case n < 768*1024:
		return "lt768k"
	case n < 1024*1024:
		return "lt1m"
	case n < 2*1024*1024:
		return "lt2m"
	default:
		return "ge2m"
	}
}

func fmtErr(err error) Result {
	return Result{Status: StatusError, Err: err}
}

// goSafe 启动一个带 recover 的子 goroutine。
//
// 解锁探测器的主要工作发生在子 goroutine 里（并发拉第三方网页/API、解析完全不可信的 JSON），
// 而 detectSafely 的 recover 只能覆盖它自己那个 goroutine：子 goroutine 一旦 panic，
// 整个进程直接退出，主 goroutine 的 defer 不会执行 → 连 panic.txt / failed-nodes.log 都写不下。
// 检测阶段的所有子 goroutine 都应通过它启动。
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
	fmt.Fprintf(os.Stderr, "[警告] 解锁检测子任务内部异常，已跳过该项: %v\n", recovered)
}
