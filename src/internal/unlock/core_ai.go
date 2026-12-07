package unlock

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/biter777/countries"
	"github.com/goccy/go-json"
)

// OpenAI 明确不提供服务的国家/地区集合（ISO-2）
var openAIBlockedCountries = map[string]bool{
	"CN": true, "HK": true, "MO": true, "RU": true, "BY": true,
	"IR": true, "KP": true, "SY": true, "CU": true,
}

// Anthropic Claude 不支持的常见受限地区（ISO-2）
var claudeBlockedCountries = map[string]bool{
	"CN": true, "HK": true, "MO": true, "RU": true, "BY": true,
	"IR": true, "KP": true, "SY": true, "CU": true,
}

// Gemini 不运营地区（ISO-3，参考 subs-check-pro 最新规则：HKG/MAC 已开放）
var geminiBlockedAlpha3 = map[string]bool{
	"CHN": true, "RUS": true, "BLR": true,
	"CUB": true, "IRN": true, "PRK": true, "SYR": true,
}

// 与 geminiBlockedAlpha3 一一对应的 ISO-2 集合，用于与落地国家（ISO-2）
// 比较「是否封锁」属性，避免依赖区域代码库的 alpha2 查询接口。
var geminiBlockedAlpha2 = map[string]bool{
	"CN": true, "RU": true, "BY": true,
	"CU": true, "IR": true, "KP": true, "SY": true,
}

var (
	reGeminiRegion    = regexp.MustCompile(`\[1,null,null,\d+,\d+,\\?"([A-Z]{3})\\?"`)
	reGeminiRegionAlt = regexp.MustCompile(`,2,1,200,"([A-Z]{3})"`)
	// 旧数组格式：[45700351,null,true,null,null,null,"edHLke"]
	reGeminiEdHLke = regexp.MustCompile(`\[45700351,null,(true|false),null,null,null,\\?"edHLke\\?"\]`)
	reGeminiXgpeRd = regexp.MustCompile(`\[45631641,null,(true|false),null,null,null,\\?"XgpeRd\\?"\]`)
	// 新 JSON 映射表格式（2026-12 起线上实际格式）：\"45700351\":true
	reGeminiEdHLkeJSON = regexp.MustCompile(`\\?"45700351\\?"\s*:\s*(true|false)`)
	reGeminiXgpeRdJSON = regexp.MustCompile(`\\?"45631641\\?"\s*:\s*(true|false)`)
)

func init() {
	Register(PlatformDef{
		ID:         "chatgpt_web",
		ColumnName: "ChatGPT网页",
		Category:   CategoryAI,
		Detect:     detectChatGPTWeb,
	})
	Register(PlatformDef{
		ID:         "chatgpt_android",
		ColumnName: "ChatGPT安卓",
		Category:   CategoryAI,
		Detect:     detectChatGPTAndroid,
	})
	Register(PlatformDef{
		ID:         "chatgpt_ios",
		ColumnName: "ChatGPT_iOS",
		Category:   CategoryAI,
		Detect:     detectChatGPTIOS,
	})
	Register(PlatformDef{
		ID:         "gemini",
		ColumnName: "Gemini",
		Category:   CategoryAI,
		Detect:     detectGemini,
	})
	Register(PlatformDef{
		ID:         "claude",
		ColumnName: "Claude",
		Category:   CategoryAI,
		Detect:     detectClaude,
	})
}

const (
	chatGPTComplianceURL = "https://api.openai.com/compliance/cookie_requirements"
	chatGPTSessionURL    = "https://chatgpt.com/api/auth/session"
	chatGPTHomeURL       = "https://chatgpt.com/"
)

// chatGPTRegionEvidence 单节点共享的 OpenAI 地区证据（合规接口 + Cloudflare 边缘交叉核验）。
// 仅静态名单中的 trace 国家码不构成明确限制；合规国家与边缘国家冲突时保持未知。
type chatGPTRegionEvidence struct {
	region       string
	regionSource string
	evidence     string
	locked       bool
	reason       string
	err          error
}

func (d chatGPTRegionEvidence) toResult() Result {
	if d.locked {
		evidence := d.evidence
		if evidence == "" {
			evidence = "OpenAI 接口返回不支持当前国家/地区"
		}
		return Result{Status: StatusLocked, Region: d.region, Evidence: evidence, RegionSource: d.regionSource, Reason: d.reason}
	}
	err := d.err
	if err == nil {
		err = fmt.Errorf("ChatGPT 地区证据不足")
	}
	return Result{Status: StatusError, Region: d.region, RegionSource: d.regionSource, Reason: d.reason, Err: err}
}

func (e *SharedEnv) assessChatGPTRegion(ctx context.Context) chatGPTRegionEvidence {
	for {
		e.chatGPTRegionMu.Lock()
		if e.chatGPTRegionDone {
			d := e.chatGPTRegionData
			e.chatGPTRegionMu.Unlock()
			return d
		}
		if pending := e.chatGPTRegionPending; pending != nil {
			e.chatGPTRegionMu.Unlock()
			select {
			case <-pending:
				continue
			case <-ctx.Done():
				return chatGPTRegionEvidence{reason: "request_error", err: ctx.Err()}
			}
		}
		pending := make(chan struct{})
		e.chatGPTRegionPending = pending
		e.chatGPTRegionMu.Unlock()

		d := e.probeChatGPTRegion(ctx)
		// 调用方超时/取消或瞬时网络错误不固化为该节点的永久结论，留给下一次重试。
		cacheable := ctx.Err() == nil && (d.locked || d.err == nil || !isTransientNetError(d.err))
		e.chatGPTRegionMu.Lock()
		if cacheable {
			e.chatGPTRegionData = d
			e.chatGPTRegionDone = true
		}
		e.chatGPTRegionPending = nil
		close(pending)
		e.chatGPTRegionMu.Unlock()
		return d
	}
}

func (e *SharedEnv) probeChatGPTRegion(ctx context.Context) chatGPTRegionEvidence {
	type complianceResp struct {
		code int
		body []byte
		err  error
	}
	ch := make(chan complianceResp, 1)
	go func() {
		cli := e.NewClient(3)
		code, body, _, err := doRequestRead(ctx, cli, http.MethodGet, chatGPTComplianceURL, nil, nil, 64*1024)
		ch <- complianceResp{code: code, body: body, err: err}
	}()
	traceRegion, traceErr := e.getChatGPTTrace(ctx)
	resp := <-ch
	if resp.err != nil {
		return chatGPTRegionEvidence{reason: "request_error", err: resp.err}
	}

	lower := strings.ToLower(string(resp.body))
	if country, blocked := chatGPTExplicitBlockKind(lower); blocked {
		reason := "unsupported_region"
		evidence := "OpenAI 合规接口返回不支持当前国家/地区"
		if country == "ip" {
			reason = "ip_blocked"
			evidence = "OpenAI 合规接口返回明确 IP/代理限制"
		}
		region := ""
		source := ""
		if validOpenAIRegion(traceRegion) {
			region, source = traceRegion, "chatgpt_trace"
		}
		return chatGPTRegionEvidence{region: region, regionSource: source, evidence: evidence, locked: true, reason: reason}
	}
	// 403、验证页与通用拒绝不等于明确的地区封锁。
	if resp.code == http.StatusForbidden || hasChatGPTChallenge(lower) {
		return chatGPTRegionEvidence{reason: "challenge_or_forbidden", err: fmt.Errorf("ChatGPT 接口受限或遇到验证，无法确认地区可用性")}
	}
	if resp.code == http.StatusTooManyRequests {
		return chatGPTRegionEvidence{reason: "rate_limited", err: fmt.Errorf("ChatGPT 接口 HTTP 429，无法确认可用性")}
	}
	if resp.code < 200 || resp.code >= 300 {
		return chatGPTRegionEvidence{reason: "http_error", err: fmt.Errorf("ChatGPT 接口 HTTP %d，无法确认可用性", resp.code)}
	}

	var parsed struct {
		Country               string `json:"country"`
		CookieConsentRequired *bool  `json:"cookie_consent_required"`
	}
	if json.Unmarshal(resp.body, &parsed) != nil {
		return chatGPTRegionEvidence{reason: "invalid_response", err: fmt.Errorf("ChatGPT 合规响应无法解析")}
	}
	region := strings.ToUpper(strings.TrimSpace(parsed.Country))
	source := "openai_compliance"
	evidence := "合规接口返回国家信息"
	if !validOpenAIRegion(region) {
		if parsed.CookieConsentRequired == nil {
			return chatGPTRegionEvidence{reason: "missing_country", err: fmt.Errorf("ChatGPT 合规响应缺少有效国家信息或地区证据")}
		}
		if !validOpenAIRegion(traceRegion) {
			if traceErr != nil {
				return chatGPTRegionEvidence{reason: "request_error", err: fmt.Errorf("ChatGPT 服务边缘地区获取失败: %w", traceErr)}
			}
			return chatGPTRegionEvidence{reason: "missing_country", err: fmt.Errorf("ChatGPT 合规响应缺少有效国家信息或地区证据")}
		}
		region = traceRegion
		source = "chatgpt_trace"
		evidence = "合规接口返回 Cookie 配置，地区来自服务边缘"
	} else if validOpenAIRegion(traceRegion) && traceRegion != region {
		return chatGPTRegionEvidence{reason: "region_conflict", err: fmt.Errorf("ChatGPT 地区证据不一致：合规接口 %s，服务边缘 %s", region, traceRegion)}
	}
	if openAIBlockedCountries[region] {
		if source == "openai_compliance" {
			return chatGPTRegionEvidence{region: region, evidence: "合规接口国家在不受支持名单", regionSource: source, locked: true, reason: "unsupported_region"}
		}
		return chatGPTRegionEvidence{region: region, regionSource: source, reason: "static_region", err: fmt.Errorf("ChatGPT 地区 %s 需进一步确认，静态名单不构成限制证据", region)}
	}
	return chatGPTRegionEvidence{region: region, regionSource: source, evidence: evidence}
}

// chatGPTWebEvidence 单节点 chatgpt.com 网页侧边缘核验结果。
// passed 表示匿名会话接口返回合法 JSON；shellOK 仅表示首页文档可达；
// blocked 表示明确遇到验证页、WAF 拒绝或限流（地区支持但网页被风控）。
type chatGPTWebEvidence struct {
	passed  bool
	shellOK bool
	locked  bool
	blocked bool
	reason  string
	err     error
}

func (e *SharedEnv) assessChatGPTWeb(ctx context.Context) chatGPTWebEvidence {
	for {
		e.chatGPTWebMu.Lock()
		if e.chatGPTWebDone {
			d := e.chatGPTWebData
			e.chatGPTWebMu.Unlock()
			return d
		}
		if pending := e.chatGPTWebPending; pending != nil {
			e.chatGPTWebMu.Unlock()
			select {
			case <-pending:
				continue
			case <-ctx.Done():
				return chatGPTWebEvidence{reason: "session_request_error", err: ctx.Err()}
			}
		}
		pending := make(chan struct{})
		e.chatGPTWebPending = pending
		e.chatGPTWebMu.Unlock()

		d := e.probeChatGPTWeb(ctx)
		cacheable := ctx.Err() == nil && (d.passed || d.shellOK || d.locked || d.blocked || !isTransientNetError(d.err))
		e.chatGPTWebMu.Lock()
		if cacheable {
			e.chatGPTWebData = d
			e.chatGPTWebDone = true
		}
		e.chatGPTWebPending = nil
		close(pending)
		e.chatGPTWebMu.Unlock()
		return d
	}
}

func chatGPTSameWebHost(rawURL string) bool {
	if rawURL == "" {
		return false
	}
	u, err := url.Parse(rawURL)
	if err != nil || !strings.EqualFold(u.Scheme, "https") {
		return false
	}
	host := strings.ToLower(u.Hostname())
	return host == "chatgpt.com" || host == "chat.openai.com"
}

// chatGPTExplicitBlockKind 仅用于小体积 API/错误响应或非应用壳页面：识别 OpenAI 明确的
// 国家/地区或 IP/代理限制代码与文案。200 的应用壳 HTML 可能内联 i18n 常量，不走此全文匹配。
func chatGPTExplicitBlockKind(lower string) (kind string, ok bool) {
	if kind, ok := chatGPTExplicitCodeKind(lower); ok {
		return kind, true
	}
	for _, tok := range []string{
		"services are not available in your country",
		"chatgpt is not available in your country",
		"openai's services are not available in your country",
	} {
		if strings.Contains(lower, tok) {
			return "country", true
		}
	}
	return "", false
}

// chatGPTExplicitCodeKind 识别结构化错误码（可用于 200 JSON 的 error/code 字段）。
func chatGPTExplicitCodeKind(lower string) (kind string, ok bool) {
	for _, tok := range []string{
		"unsupported_country_region_territory",
		"unsupported_country",
		"country_not_supported",
		"unsupported_region",
	} {
		if strings.Contains(lower, tok) {
			return "country", true
		}
	}
	for _, tok := range []string{"disallowed_isp", "vpn_detected", "vpn is not allowed"} {
		if strings.Contains(lower, tok) {
			return "ip", true
		}
	}
	return "", false
}

// hasStrongChatGPTChallenge 只含不会出现在正常 ChatGPT 应用壳内的 Cloudflare/WAF 页特征。
func hasStrongChatGPTChallenge(lower string) bool {
	for _, tok := range []string{
		"cf_chl", "_cf_chl_opt", "challenge-platform",
		"just a moment...", "<title>just a moment",
		"verify you are human", "verifying you are human",
		"enable javascript and cookies to continue",
		"error code: 1020", "attention required!", "sorry, you have been blocked",
	} {
		if strings.Contains(lower, tok) {
			return true
		}
	}
	return false
}

// hasChatGPTChallenge 用于小响应或非 200 页面；大 HTML 应用壳可能内联 access denied / captcha 文案。
func hasChatGPTChallenge(lower string) bool {
	if hasStrongChatGPTChallenge(lower) {
		return true
	}
	for _, tok := range []string{"access denied", "request is not allowed", "cf-turnstile", "captcha"} {
		if strings.Contains(lower, tok) {
			return true
		}
	}
	return false
}

func looksLikeChatGPTDocument(lower string) bool {
	if !strings.Contains(lower, "chatgpt") || hasStrongChatGPTChallenge(lower) {
		return false
	}
	for _, tok := range []string{"cdn.oaistatic.com", "__remixcontext", "__next_data__", `id="root"`, "<title>chatgpt", "auth.openai.com"} {
		if strings.Contains(lower, tok) {
			return true
		}
	}
	return false
}

func chatGPTLockedWebEvidence(kind string, source string) chatGPTWebEvidence {
	reason := "unsupported_region"
	if kind == "ip" {
		reason = "ip_blocked"
	}
	return chatGPTWebEvidence{locked: true, reason: reason, err: fmt.Errorf("ChatGPT %s返回明确限制（%s）", source, reason)}
}

func chatGPTBrowserSecHeaders() map[string]string {
	return map[string]string{
		"Sec-Ch-Ua":          `"Chromium";v="131", "Not_A Brand";v="24"`,
		"Sec-Ch-Ua-Mobile":   "?0",
		"Sec-Ch-Ua-Platform": `"Windows"`,
	}
}

func mergeHeaders(base, extra map[string]string) map[string]string {
	out := make(map[string]string, len(base)+len(extra))
	for k, v := range base {
		out[k] = v
	}
	for k, v := range extra {
		out[k] = v
	}
	return out
}

// probeChatGPTWeb 使用 Chrome uTLS 指纹 + 独立 CookieJar 探测 chatgpt.com 匿名会话接口。
// 与旧版「只查合规接口 + trace」相比，能识别「国家受支持但机房 IP 被 chatgpt.com 边缘拦截」。
func (e *SharedEnv) probeChatGPTWeb(ctx context.Context) chatGPTWebEvidence {
	jar, _ := cookiejar.New(nil)
	cli := &http.Client{
		Transport: e.BrowserTransport(),
		Timeout:   0,
		Jar:       jar,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 3 || !chatGPTSameWebHost(req.URL.String()) {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
	sessionHeaders := mergeHeaders(chatGPTBrowserSecHeaders(), map[string]string{
		"Accept":          "*/*",
		"Referer":         chatGPTHomeURL,
		"Sec-Fetch-Dest":  "empty",
		"Sec-Fetch-Mode":  "cors",
		"Sec-Fetch-Site":  "same-origin",
		"Accept-Language": "en-US,en;q=0.9",
	})
	code, body, finalURL, err := doRequestRead(ctx, cli, http.MethodGet, chatGPTSessionURL, sessionHeaders, nil, 256*1024)
	if err != nil {
		reason := "session_request_error"
		if errors.Is(err, context.DeadlineExceeded) || isTimeoutErr(err) {
			reason = "session_timeout"
		}
		return chatGPTWebEvidence{reason: reason, err: fmt.Errorf("ChatGPT 网页会话探测未完成: %w", err)}
	}
	lower := strings.ToLower(string(body))
	if finalURL != "" && !chatGPTSameWebHost(finalURL) {
		return chatGPTWebEvidence{reason: "session_foreign_redirect", err: fmt.Errorf("ChatGPT 会话接口重定向到非官方主机")}
	}
	if code == http.StatusOK {
		var obj map[string]json.RawMessage
		if json.Unmarshal(body, &obj) == nil && obj != nil {
			// 200 合法 JSON：只检查 error / code 字段，不把正常负载里的普通字段当限制。
			for _, field := range []string{"error", "code"} {
				if raw, present := obj[field]; present && string(raw) != "null" {
					if kind, ok := chatGPTExplicitBlockKind(strings.ToLower(string(raw))); ok {
						return chatGPTLockedWebEvidence(kind, "网页会话接口")
					}
				}
			}
			return chatGPTWebEvidence{passed: true, reason: "session_ok"}
		}
		if kind, ok := chatGPTExplicitBlockKind(lower); ok {
			return chatGPTLockedWebEvidence(kind, "网页会话接口")
		}
		if hasChatGPTChallenge(lower) {
			return chatGPTWebEvidence{blocked: true, reason: "challenge", err: fmt.Errorf("ChatGPT 网页会话接口返回验证页")}
		}
		// 200 但非 JSON：可能是端点形态变化，回退首页文档复核，不直接判锁定。
	} else {
		if kind, ok := chatGPTExplicitBlockKind(lower); ok {
			return chatGPTLockedWebEvidence(kind, "网页会话接口")
		}
		if code == http.StatusTooManyRequests {
			return chatGPTWebEvidence{blocked: true, reason: "rate_limited", err: fmt.Errorf("ChatGPT 网页会话接口 HTTP 429，边缘限流")}
		}
		if code == http.StatusForbidden || hasChatGPTChallenge(lower) {
			return chatGPTWebEvidence{blocked: true, reason: "challenge", err: fmt.Errorf("ChatGPT 网页会话接口被边缘风控或验证拦截（HTTP %d）", code)}
		}
	}

	// 端点漂移（404/405/非 JSON/5xx）时复核首页；剩余预算不足则不叠加必超时的请求。
	if deadline, ok := ctx.Deadline(); ok && time.Until(deadline) < 1200*time.Millisecond {
		return chatGPTWebEvidence{reason: "session_unverified", err: fmt.Errorf("ChatGPT 会话接口 HTTP %d 非结论响应，剩余时间不足复核", code)}
	}
	docHeaders := mergeHeaders(chatGPTBrowserSecHeaders(), map[string]string{
		"Accept":                    "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
		"Sec-Fetch-Dest":            "document",
		"Sec-Fetch-Mode":            "navigate",
		"Sec-Fetch-Site":            "none",
		"Sec-Fetch-User":            "?1",
		"Upgrade-Insecure-Requests": "1",
	})
	docCode, docBody, docURL, docErr := doRequestRead(ctx, cli, http.MethodGet, chatGPTHomeURL, docHeaders, nil, 768*1024)
	if docErr != nil {
		return chatGPTWebEvidence{reason: "session_unverified", err: fmt.Errorf("ChatGPT 会话接口 HTTP %d 非结论响应，首页复核失败: %w", code, docErr)}
	}
	docLower := strings.ToLower(string(docBody))
	if finalDocURL := docURL; finalDocURL != "" && !chatGPTSameWebHost(finalDocURL) {
		return chatGPTWebEvidence{reason: "session_foreign_redirect", err: fmt.Errorf("ChatGPT 首页重定向到非官方主机")}
	}
	shell := docCode == http.StatusOK && looksLikeChatGPTDocument(docLower)
	if !shell {
		if kind, ok := chatGPTExplicitBlockKind(docLower); ok {
			return chatGPTLockedWebEvidence(kind, "首页")
		}
	}
	if docCode == http.StatusTooManyRequests {
		return chatGPTWebEvidence{blocked: true, reason: "rate_limited", err: fmt.Errorf("ChatGPT 首页 HTTP 429，边缘限流")}
	}
	if docCode == http.StatusForbidden || hasStrongChatGPTChallenge(docLower) || (!shell && hasChatGPTChallenge(docLower)) {
		return chatGPTWebEvidence{blocked: true, reason: "challenge", err: fmt.Errorf("ChatGPT 会话接口 HTTP %d，首页被验证或风控拦截（HTTP %d）", code, docCode)}
	}
	if shell {
		return chatGPTWebEvidence{shellOK: true, reason: "document_only"}
	}
	return chatGPTWebEvidence{reason: "session_unverified", err: fmt.Errorf("ChatGPT 会话接口 HTTP %d，首页复核 HTTP %d，未完成网页风控核验", code, docCode)}
}

func isTimeoutErr(err error) bool {
	var netErr net.Error
	return errors.As(err, &netErr) && netErr.Timeout()
}

// detectChatGPTWeb 检测 ChatGPT 网页端：地区合规 + chatgpt.com 匿名会话边缘核验。
//   - √：地区受支持且匿名会话接口返回合法 JSON（仍未验证账号登录/订阅）。
//   - √(风控未验证)：地区受支持，但会话端点漂移（仅首页可达）或瞬时失败，未完成网页风控核验。
//   - -（风控）：地区受支持，但 chatgpt.com 会话/首页明确返回 403 验证、WAF 拒绝或 429 限流。
//   - ×：OpenAI 明确返回不支持国家/地区、合规国家在不支持名单或明确 IP/代理限制。
func detectChatGPTWeb(ctx context.Context, env *SharedEnv) Result {
	regCh := make(chan chatGPTRegionEvidence, 1)
	go func() { regCh <- env.assessChatGPTRegion(ctx) }()
	web := env.assessChatGPTWeb(ctx)
	reg := <-regCh

	if reg.locked {
		return reg.toResult()
	}
	if web.locked {
		evidence := "ChatGPT 网页端返回不支持当前国家/地区"
		if web.reason == "ip_blocked" {
			evidence = "ChatGPT 网页端返回明确 IP/代理限制"
		}
		return Result{Status: StatusLocked, Region: reg.region, RegionSource: reg.regionSource, Evidence: evidence, Reason: web.reason}
	}
	if reg.err != nil || reg.region == "" {
		return reg.toResult()
	}
	if web.blocked {
		err := web.err
		if err == nil {
			err = fmt.Errorf("ChatGPT 网页端被边缘风控拦截")
		}
		return Result{Status: StatusError, Region: reg.region, RegionSource: reg.regionSource, Reason: web.reason, Err: err}
	}
	if web.passed {
		return Result{
			Status:       StatusUnlocked,
			Region:       reg.region,
			RegionSource: reg.regionSource,
			Evidence:     reg.evidence + "；ChatGPT 匿名会话接口通过（未验证登录）",
			Reason:       "session_ok",
		}
	}
	evidence := reg.evidence + "；网页会话探测未完成，风控未验证"
	reason := web.reason
	if reason == "" {
		reason = "session_unverified"
	}
	if web.shellOK {
		evidence = reg.evidence + "；ChatGPT 首页可达，会话端点未确认"
		reason = "document_only"
	}
	return Result{
		Status:       StatusUnlocked,
		Region:       reg.region,
		RegionSource: reg.regionSource,
		Note:         "风控未验证",
		Evidence:     evidence,
		Reason:       reason,
	}
}

func validOpenAIRegion(region string) bool {
	if len(region) != 2 {
		return false
	}
	region = strings.ToUpper(region)
	if region == "XX" {
		return false // Cloudflare 未知地区占位码，不能当作有效国家
	}
	return region[0] >= 'A' && region[0] <= 'Z' && region[1] >= 'A' && region[1] <= 'Z'
}

func chatGPTMobileEvidence(code int, body []byte) *Result {
	lower := strings.ToLower(string(body))
	if kind, ok := chatGPTExplicitBlockKind(lower); ok {
		r := fmtLocked()
		r.Reason = "unsupported_region"
		r.Evidence = "移动端接口返回不支持当前国家/地区"
		if kind == "ip" {
			r.Reason = "ip_blocked"
			r.Evidence = "移动端接口返回明确 IP/代理限制"
		}
		return &r
	}
	if code == http.StatusForbidden || strings.Contains(lower, "cf_chl") || strings.Contains(lower, "just a moment") {
		r := fmtErrReason("challenge", fmt.Errorf("ChatGPT 接口受限或遇到验证，无法确认地区可用性"))
		return &r
	}
	if code == http.StatusTooManyRequests {
		r := fmtErrReason("rate_limited", fmt.Errorf("ChatGPT 接口 HTTP 429，无法确认可用性"))
		return &r
	}
	if code < 200 || code >= 300 {
		r := fmtErrReason("http_error", fmt.Errorf("ChatGPT 接口 HTTP %d，无法确认可用性", code))
		return &r
	}
	var parsed struct {
		Status string `json:"status"`
		OK     *bool  `json:"ok"`
	}
	if json.Unmarshal(body, &parsed) != nil || (parsed.OK == nil && parsed.Status == "") {
		r := fmtErrReason("missing_mobile_evidence", fmt.Errorf("ChatGPT 移动端响应缺少可用性证据"))
		return &r
	}
	status := strings.ToLower(strings.TrimSpace(parsed.Status))
	if (parsed.OK != nil && !*parsed.OK) || (status != "" && status != "ok" && status != "normal" && status != "healthy" && status != "operational") {
		r := fmtErrReason("unexpected_mobile_status", fmt.Errorf("ChatGPT 移动端状态不明确"))
		return &r
	}
	return nil
}

// detectChatGPTMobile 检测移动端状态接口并结合共享地区证据分级。
// server_status/v1 只证明平台边缘健康与地区可用，不等于通过登录风控或
// Play Integrity / App Attest 设备校验，因此通过时明确括注「地区支持」。
func detectChatGPTMobile(ctx context.Context, env *SharedEnv, statusURL string, headers map[string]string) Result {
	regCh := make(chan chatGPTRegionEvidence, 1)
	go func() { regCh <- env.assessChatGPTRegion(ctx) }()

	cli := env.NewClient(3)
	code, body, _, err := doRequestRead(ctx, cli, http.MethodGet, statusURL, headers, nil, 64*1024)
	if err != nil {
		return fmtErr(err)
	}
	if result := chatGPTMobileEvidence(code, body); result != nil {
		return *result
	}
	reg := <-regCh
	if reg.locked || reg.err != nil || reg.region == "" {
		return reg.toResult()
	}
	return Result{
		Status:       StatusUnlocked,
		Region:       reg.region,
		RegionSource: reg.regionSource,
		Note:         "地区支持",
		Evidence:     "移动端状态接口正常；" + reg.evidence + "；未验证登录与设备完整性校验",
		Reason:       "mobile_region_ok",
	}
}

// detectChatGPTAndroid 以 Android 原生客户端请求形态检测服务状态与地区可用性
func detectChatGPTAndroid(ctx context.Context, env *SharedEnv) Result {
	headers := map[string]string{
		"User-Agent":       "ChatGPT/1.2026.0 (Linux; Android 15; Pixel 8 Pro)",
		"Accept":           "application/json",
		"Accept-Language":  "en-US,en;q=0.9",
		"X-Requested-With": "com.openai.chatgpt",
	}
	return detectChatGPTMobile(ctx, env, "https://android.chat.openai.com/public-api/mobile/server_status/v1", headers)
}

// detectChatGPTIOS 以 iOS 原生客户端请求形态检测服务状态与地区可用性（Bundle ID: com.openai.chat）
func detectChatGPTIOS(ctx context.Context, env *SharedEnv) Result {
	headers := map[string]string{
		"User-Agent":      "ChatGPT/1.2026.0 (iPhone; iOS 18.2; Scale/3.00)",
		"Accept":          "application/json",
		"Accept-Language": "en-US,en;q=0.9",
	}
	return detectChatGPTMobile(ctx, env, "https://ios.chat.openai.com/public-api/mobile/server_status/v1", headers)
}

// detectGemini 检测 Google Gemini 可用性与三位地区码（含 /sorry/ 风控自动降级校准）。
// 先探 /app 应用页（政策数据与功能标记更完整），不结论时回退根路径复核。
// 判定纪律：
//   - 页面政策地区是主证据：不在封锁名单（CHN/RUS/BLR/CUB/IRN/PRK/SYR）即判可用；
//     页面明确声明本地区不可用时判限制。
//   - 功能标记（edHLke / XgpeRd）只用于「封锁名单内」识别可能已解封，不是判可用的前提
//     （EU 等支持地区该标记本就为假，旧实现要求标记为真导致 √ 恒为 0）。
//   - 验证页（/sorry/）、Cloudflare 挑战、地区缺失或证据冲突一律保持未知，不猜结论。
func detectGemini(ctx context.Context, env *SharedEnv) Result {
	// 双页并发探测：结论合并优先级不变，但总耗时约等于单页（与单请求超时契约一致）。
	targets := []string{"https://gemini.google.com/app", "https://gemini.google.com/"}
	type geminiProbeResult struct {
		idx int
		o   geminiPageOutcome
	}
	subCtxs := make([]context.Context, len(targets))
	cancels := make([]context.CancelFunc, len(targets))
	for i := range targets {
		subCtxs[i], cancels[i] = context.WithCancel(ctx)
		defer cancels[i]()
	}

	results := make(chan geminiProbeResult, len(targets))
	var wg sync.WaitGroup
	for i, target := range targets {
		wg.Add(1)
		go func(idx int, target string) {
			defer wg.Done()
			results <- geminiProbeResult{idx: idx, o: probeGeminiPage(subCtxs[idx], env, target)}
		}(i, target)
	}
	go func() {
		wg.Wait()
		close(results)
	}()
	ordered := make([]geminiPageOutcome, len(targets))
	for r := range results {
		ordered[r.idx] = r.o
		if r.idx == 0 && r.o.conclusive {
			cancels[1]()
		}
	}
	app, root := ordered[0], ordered[1]
	if app.conclusive {
		return app.result
	}
	if root.conclusive {
		return root.result
	}
	if app.result.Reason == "suspect_region" {
		return app.result
	}
	return root.result
}

type geminiPageOutcome struct {
	result     Result
	conclusive bool
}

func geminiInconclusive(reason string, err error) geminiPageOutcome {
	return geminiInconclusiveRegion(reason, "", err)
}

// geminiInconclusiveRegion 在不确定结论里保留页面自报地区，供诊断统计
// 「页面地区 vs 落地地区」分布；该字段不参与 CSV 输出。
func geminiInconclusiveRegion(reason, pageRegion string, err error) geminiPageOutcome {
	return geminiPageOutcome{result: Result{Status: StatusError, Reason: reason, PageRegion: pageRegion, Err: err}}
}

func probeGeminiPage(ctx context.Context, env *SharedEnv, target string) geminiPageOutcome {
	var botDetected bool
	cli := &http.Client{
		Transport: env.BrowserTransport(),
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if strings.Contains(req.URL.Path, "/sorry/") {
				botDetected = true
				return http.ErrUseLastResponse
			}
			if len(via) >= 5 {
				return http.ErrUseLastResponse
			}
			return nil
		},
	}

	code, body, finalURL, err := doRequestRead(ctx, cli, http.MethodGet, target, nil, nil, 4*1024*1024)
	if err != nil {
		return geminiInconclusive("request_error", err)
	}
	if botDetected {
		return geminiInconclusive("bot_detected", fmt.Errorf("Gemini 返回验证页，无法确认可用性"))
	}
	u, parseErr := url.Parse(finalURL)
	if parseErr != nil || !strings.EqualFold(u.Hostname(), "gemini.google.com") {
		return geminiInconclusive("foreign_redirect", fmt.Errorf("Gemini 重定向到其他站点，无法确认可用性"))
	}
	if code != http.StatusOK {
		return geminiInconclusive("http_error", fmt.Errorf("Gemini HTTP %d，无法判断地区限制", code))
	}
	lowerBody := strings.ToLower(string(body))
	if strings.Contains(lowerBody, "cf_chl") || strings.Contains(lowerBody, "just a moment") {
		return geminiInconclusive("challenge", fmt.Errorf("Gemini 返回验证页，无法确认可用性"))
	}

	region := ""
	regionFromAlt := false
	if m := reGeminiRegion.FindSubmatch(body); len(m) > 1 {
		region = string(m[1])
	} else if m := reGeminiRegionAlt.FindSubmatch(body); len(m) > 1 {
		region = string(m[1])
		regionFromAlt = true
	}
	if region == "" {
		return geminiInconclusive("no_region", fmt.Errorf("Gemini 页面缺少地区及可用性证据"))
	}
	country := countries.ByName(region)
	if country == countries.Unknown || country.Alpha3() != region {
		return geminiInconclusiveRegion("invalid_region", region, fmt.Errorf("Gemini 页面地区代码无效"))
	}

	edTrue := geminiFlagTrueAny(reGeminiEdHLke, reGeminiEdHLkeJSON, body)
	xgTrue := geminiFlagTrueAny(reGeminiXgpeRd, reGeminiXgpeRdJSON, body)

	// 页面明确给出「本地区不可用」文案时直接判限制（无需地区名单配合）。
	if geminiUnavailableText(lowerBody) {
		return geminiPageOutcome{conclusive: true, result: Result{Status: StatusLocked, Region: region, Evidence: "页面明确声明该地区不可用", Reason: "policy_region_blocked", RegionSource: "gemini_page"}}
	}

	// 备用正则提取的地区证据较弱：若它与落地国家在「是否封锁地区」上冲突，
	// 视为地区证据不一致而非直接定性（实测曾出现落地 IT 却提取到封锁区代码，
	// 导致整批节点被误判 ×）。主正则提取结果与落地不一致时仍按页面证据判定。
	landingAlpha2 := strings.ToUpper(strings.TrimSpace(env.LandingCountry))
	if regionFromAlt && landingAlpha2 != "" && landingAlpha2 != "-" && landingAlpha2 != country.Alpha2() &&
		geminiBlockedAlpha3[region] != geminiBlockedAlpha2[landingAlpha2] {
		return geminiInconclusiveRegion("suspect_region", region, fmt.Errorf("Gemini 页面地区 %s 与落地国家 %s 在封锁属性上不一致", region, landingAlpha2))
	}

	if !geminiBlockedAlpha3[region] {
		// 支持地区：页面政策地区已由 Google 按出口 IP 给出，本身即可用性证据；
		// 功能标记不是可用性前提（EU 等地区该标记本就为 false，早期实现据此
		// 要求标记为真，导致支持地区整片判不出 √，实测 √ 恒为 0）。
		return geminiPageOutcome{conclusive: true, result: Result{Status: StatusUnlocked, Region: region, Evidence: "页面政策地区在支持名单；匿名页面正常返回", RegionSource: "gemini_page"}}
	}

	// 封锁名单内：功能标记只用于识别「可能已解封」，不作为判 × 的前提。
	if edTrue && xgTrue {
		return geminiInconclusiveRegion("suspect_region", region, fmt.Errorf("Gemini 地区 %s 在封锁名单但两项功能标记均为真，可能已解封，需进一步确认", region))
	}
	if edTrue || xgTrue {
		// 仅一项为真、另一项为假：政策地区与功能标记证据冲突，保持未知。
		return geminiInconclusiveRegion("contradictory_flags", region, fmt.Errorf("Gemini 地区 %s 在封锁名单但功能标记证据不一致", region))
	}
	return geminiPageOutcome{conclusive: true, result: Result{Status: StatusLocked, Region: region, Evidence: "页面政策地区在封锁名单且功能标记未显示已开放", Reason: "policy_region_blocked", RegionSource: "gemini_page"}}
}

// geminiUnavailableText 页面按已知格式声明「Gemini 在本地区不可用」。
// 仅匹配 Gemini 专属文案，避免把通用 "not available in your country" 误当依据。
func geminiUnavailableText(lowerBody string) bool {
	for _, marker := range []string{
		"gemini isn't available in your country",
		"gemini is not available in your country",
		"gemini isn't available in your region",
		"gemini is not available in your region",
		"gemini isn't available in this country",
		"gemini is not available in this country",
	} {
		if strings.Contains(lowerBody, marker) {
			return true
		}
	}
	return false
}

func geminiFlagTrue(re *regexp.Regexp, body []byte) bool {
	m := re.FindSubmatch(body)
	return len(m) > 1 && string(m[1]) == "true"
}

// geminiFlagTrueAny 同时兼容两种页面格式：旧数组式 [45700351,null,true,...]
// 与 2026-12 起线上实际使用的 JSON 映射表 \"45700351\":true。任一格式给出
// true 即为真；标记缺失或为假都按「未显示已开放」处理（只有 true 才改变判定）。
func geminiFlagTrueAny(arrayRe, jsonRe *regexp.Regexp, body []byte) bool {
	return geminiFlagTrue(arrayRe, body) || geminiFlagTrue(jsonRe, body)
}

// Claude API 地区探针（不经过 claude.ai 的 Cloudflare 人机验证）
//
// 背景：claude.ai/login 对数据中心出口经常返回 CF 验证页（just a moment / cf_chl），
// 原始 HTML 里没有任何地区证据，只能记「未知」。而 api.anthropic.com 走同一份
// Anthropic 支持地区名单（Claude.ai / Claude Code / API 共用），且该端点不做人机
// 验证：无凭据请求在支持地区返回 401 authentication_error，在不支持地区返回
// 403（not available in your region）。因此用无凭据 API 请求即可独立判定地区。
const (
	claudeAPIURL = "https://api.anthropic.com/v1/messages"
	// claudeAPIProbeBody 故意留空 messages：无凭据时先被鉴权拦截（401），
	// 不会真正消耗模型调用；不支持地区则在边缘就被 403 拦下。
	claudeAPIProbeBody = `{"model":"claude-3-5-haiku-latest","max_tokens":1,"messages":[]}`
)

// probeClaudeAPIRegion 用无凭据 API 请求判定 Claude 支持地区。
// 返回值：StatusUnlocked（支持地区）/ StatusLocked（不支持地区）/ StatusError（证据不足）。
func probeClaudeAPIRegion(ctx context.Context, env *SharedEnv) Result {
	cli := env.NewClient(3)
	headers := map[string]string{
		"Content-Type":      "application/json",
		"anthropic-version": "2023-06-01",
		"User-Agent":        claudeCodeUserAgent,
	}
	code, body, finalURL, err := doRequestRead(ctx, cli, http.MethodPost, claudeAPIURL, headers, strings.NewReader(claudeAPIProbeBody), 64*1024)
	if err != nil {
		return Result{Status: StatusError, Reason: "request_error", Err: err}
	}
	if u, parseErr := url.Parse(finalURL); parseErr != nil || !strings.EqualFold(u.Hostname(), "api.anthropic.com") {
		return Result{Status: StatusError, Reason: "foreign_redirect", Err: fmt.Errorf("Claude API 重定向到其他站点，无法确认可用性")}
	}
	lower := strings.ToLower(string(body))
	landing := strings.ToUpper(strings.TrimSpace(env.LandingCountry))

	// 不支持地区：Anthropic 边缘直接返 403，正文含地区字样。
	if code == http.StatusForbidden &&
		(strings.Contains(lower, "not available in your region") ||
			strings.Contains(lower, "unsupported_country_region_territory") ||
			strings.Contains(lower, "unsupported region") ||
			strings.Contains(lower, "not supported in your")) {
		return Result{Status: StatusLocked, Region: landing, Evidence: "Claude API 边缘返回地区不支持", Reason: "api_region_blocked", RegionSource: "anthropic_api"}
	}
	// 支持地区：鉴权在地区校验之后，因此无凭据也是 401（或带 authentication_error 的 400）。
	if code == http.StatusUnauthorized ||
		(code == http.StatusBadRequest && strings.Contains(lower, "authentication_error")) {
		return Result{Status: StatusUnlocked, Region: landing, Evidence: "Claude API 允许该出口，返回鉴权错误而非地区限制", Reason: "api_region_allowed", RegionSource: "anthropic_api"}
	}
	// 403 但不是地区文案：可能是 WAF/风控，不能当地区结论。
	if code == http.StatusForbidden {
		return Result{Status: StatusError, Reason: "api_forbidden_ambiguous", Err: fmt.Errorf("Claude API 返回 403 但无地区证据")}
	}
	if code == http.StatusTooManyRequests {
		return Result{Status: StatusError, Reason: "rate_limited", Err: fmt.Errorf("Claude API 返回 429，无法确认地区")}
	}
	return Result{Status: StatusError, Reason: "api_unexpected", Err: fmt.Errorf("Claude API HTTP %d，无法确认地区", code)}
}

// claudeCodeUserAgent 模拟 Claude Code 客户端；部分边缘策略对浏览器 UA 反而更严。
const claudeCodeUserAgent = "claude-cli/2.0.0 (external, cli)"

// detectClaude 检测 Anthropic Claude 区域解锁情况
func detectClaude(ctx context.Context, env *SharedEnv) Result {
	res := detectClaudeWeb(ctx, env)
	if res.Status != StatusError {
		return res
	}
	// 只有「拿不到页面证据」的情况才换 API 端点复核；网络错误等仍按原样返回。
	switch res.Reason {
	case "challenge", "http_error", "invalid_response":
	default:
		return res
	}
	// api.anthropic.com 与 Claude.ai 共用同一份支持地区名单，且不做人机验证。
	api := probeClaudeAPIRegion(ctx, env)
	if api.Status == StatusError {
		// API 也无结论时保留网页侧的原始原因，避免丢失诊断信息。
		return res
	}
	if api.Status == StatusUnlocked {
		api.Evidence = "Claude API 允许该出口（返回鉴权错误而非地区限制）；网页端被风控拦截未验证"
		api.Note = "风控未验证"
	}
	return api
}

// detectClaudeWeb 走 claude.ai 网页登录页判定（会受人机验证影响）。
func detectClaudeWeb(ctx context.Context, env *SharedEnv) Result {
	cli := env.NewBrowserClient(5)
	loc := fetchCFTraceLoc(ctx, cli, "https://claude.ai/cdn-cgi/trace")
	headers := map[string]string{
		"Accept":                    "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
		"Sec-Ch-Ua":                 `"Chromium";v="131", "Not_A Brand";v="24"`,
		"Sec-Ch-Ua-Mobile":          "?0",
		"Sec-Ch-Ua-Platform":        `"Windows"`,
		"Sec-Fetch-Dest":            "document",
		"Sec-Fetch-Mode":            "navigate",
		"Sec-Fetch-Site":            "none",
		"Sec-Fetch-User":            "?1",
		"Upgrade-Insecure-Requests": "1",
	}
	code, body, finalURL, err := doRequestRead(ctx, cli, http.MethodGet, "https://claude.ai/login", headers, nil, 2*1024*1024)
	if err != nil {
		return fmtErr(err)
	}
	lowerBody := strings.ToLower(string(body))
	// 挑战和通用错误页不因出现地区字样就当成明确限制。
	if strings.Contains(lowerBody, "just a moment") || strings.Contains(lowerBody, "cf_chl") {
		return Result{Status: StatusError, Reason: "challenge", Err: fmt.Errorf("Claude 返回验证页，无法确认网页可用性")}
	}

	u, parseErr := url.Parse(finalURL)
	trustedHost := parseErr == nil && strings.EqualFold(u.Scheme, "https") && strings.EqualFold(u.Hostname(), "claude.ai")
	// claude.ai 的官方地区提示可能重定向到 claude.com 的专用页面。
	// 仅信任精确 HTTPS 主机和路径；其他 claude.com 页面不是登录成功证据。
	officialRegionPage := parseErr == nil && strings.EqualFold(u.Scheme, "https") &&
		strings.EqualFold(u.Hostname(), "claude.com") && strings.EqualFold(strings.TrimSuffix(u.Path, "/"), "/app-unavailable-in-region")
	if (code == http.StatusOK || code == http.StatusForbidden) && (officialRegionPage || (trustedHost &&
		(strings.Contains(strings.ToLower(u.Path), "unavailable") || strings.Contains(lowerBody, "app-unavailable-in-region") || strings.Contains(lowerBody, "unavailable in your region")))) {
		return fmtLocked()
	}
	if code != http.StatusOK || !trustedHost {
		return Result{Status: StatusError, Reason: "http_error", Err: fmt.Errorf("Claude 登录页 HTTP %d 或目标不明，无法确认网页可用性", code)}
	}
	if loc == "" {
		loc = env.LandingCountry
	}
	if claudeBlockedCountries[loc] {
		return Result{Status: StatusError, Reason: "static_region_inconclusive", Err: fmt.Errorf("Claude 地区 %s 需进一步确认，静态名单不构成限制证据", loc)}
	}
	// HTTP 200、通用错误页或单独的“login”均不足以证明是 Claude 登录页。
	if !strings.Contains(lowerBody, "claude") ||
		!(strings.Contains(lowerBody, "sign in") || strings.Contains(lowerBody, "log in") || strings.Contains(lowerBody, "login") || strings.Contains(lowerBody, "__next_data__")) {
		return Result{Status: StatusError, Reason: "invalid_response", Err: fmt.Errorf("Claude 登录页缺少可验证的页面标记")}
	}
	return Result{Status: StatusUnlocked, Region: loc, Evidence: "Claude 登录页含页面标记，未验证登录和对话"}
}
