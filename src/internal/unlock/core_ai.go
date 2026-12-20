package unlock

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strings"
	"time"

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

// Gemini Web 版不面向匿名/个人开放的地区（ISO-3）。
// 依据 Google 官方《Where you can use the Gemini web app》(support.google.com/gemini/answer/13575153)：
//   - HKG / MAC 已在支持列表内，不得沿用旧脚本封锁；
//   - Mainland China 标注为 Workspace only：对匿名探针按受限处理，但不代表 Workspace 账号不可登录；
//   - 名单外有效 ISO-3 以页面政策地区与页面身份为准，功能标 edHLke 在 EU 等支持区本就为 false（见 #213）。
var geminiBlockedAlpha3 = map[string]bool{
	"CHN": true, "RUS": true, "BLR": true,
	"CUB": true, "IRN": true, "PRK": true, "SYR": true,
}

// 与 geminiBlockedAlpha3 一一对应的 ISO-2 集合，用于比较独立地区信号的「受限属性」。
var geminiBlockedAlpha2 = map[string]bool{
	"CN": true, "RU": true, "BY": true,
	"CU": true, "IR": true, "KP": true, "SY": true,
}

var (
	reGeminiRegion    = regexp.MustCompile(`\[1,null,null,\d+,\d+,\\?"([A-Z]{3})\\?"`)
	reGeminiRegionAlt = regexp.MustCompile(`,2,1,200,\\?"([A-Z]{3})\\?"`)
	// 旧数组格式：[45700351,null,true,null,null,null,"edHLke"]
	reGeminiEdHLke = regexp.MustCompile(`\[45700351,null,(true|false),null,null,null,\\?"edHLke\\?"\]`)
	reGeminiXgpeRd = regexp.MustCompile(`\[45631641,null,(true|false),null,null,null,\\?"XgpeRd\\?"\]`)
	// 新 JSON 映射表格式（2026-12 起线上实际格式）：\"45700351\":true 或 "45700351":true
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

	// trace 是可选交叉证据；首次响应已可用时只给它一个短缓冲，
	// 不让一个慢 trace 消耗整个节点预算。
	chatGPTOptionalTraceGrace = 100 * time.Millisecond
)

// chatGPTRegionEvidence 单节点共享的 OpenAI 地区证据（合规接口 + Cloudflare 边缘交叉核验）。
// api.openai.com/compliance/cookie_requirements 不保证返回 country；缺少 country 但存在
// cookie_consent_required 时回退采用服务边缘国家码（chatgpt_trace）。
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
		code     int
		hdr      http.Header
		body     []byte
		finalURL string
		err      error
	}
	ch := make(chan complianceResp, 1)
	goSafeSend(ch, complianceResp{err: fmt.Errorf("合规探测异常")}, func() complianceResp {
		cli := e.NewClient(3)
		code, hdr, body, finalURL, err := doRequestReadHeaders(ctx, cli, http.MethodGet, chatGPTComplianceURL, nil, nil, 64*1024)
		return complianceResp{code: code, hdr: hdr, body: body, finalURL: finalURL, err: err}
	})
	type traceResp struct {
		region string
		err    error
	}
	traceCh := make(chan traceResp, 1)
	goSafeSend(traceCh, traceResp{err: fmt.Errorf("边缘地区探测异常")}, func() traceResp {
		region, err := e.getChatGPTTrace(ctx)
		return traceResp{region: region, err: err}
	})
	var traceRegion string
	var traceErr error
	traceRead := false
	readTrace := func(wait bool) {
		if traceRead {
			return
		}
		traceRead = true
		if !wait {
			select {
			case tr := <-traceCh:
				traceRegion, traceErr = tr.region, tr.err
			default:
			}
			return
		}
		timer := time.NewTimer(chatGPTOptionalTraceGrace)
		defer timer.Stop()
		select {
		case tr := <-traceCh:
			traceRegion, traceErr = tr.region, tr.err
		case <-timer.C:
			// trace 是可选证据；超时后继续使用合规响应，不再等待节点预算耗尽。
		case <-ctx.Done():
			traceErr = ctx.Err()
		}
	}
	var resp complianceResp
	select {
	case resp = <-ch:
	case <-ctx.Done():
		return chatGPTRegionEvidence{reason: "request_error", err: ctx.Err()}
	}
	if resp.err != nil {
		return chatGPTRegionEvidence{reason: "request_error", err: resp.err}
	}
	if !isChatGPTComplianceResponseURL(resp.finalURL) {
		return chatGPTRegionEvidence{reason: "foreign_redirect", err: fmt.Errorf("ChatGPT 合规接口重定向到非预期主机")}
	}

	lower := strings.ToLower(string(resp.body))
	// 限流与明确验证页不能作为地区/IP 限制的证据，即使正文包含限制词。
	if resp.code == http.StatusTooManyRequests {
		return chatGPTRegionEvidence{reason: "rate_limited", err: fmt.Errorf("ChatGPT 接口 HTTP 429，无法确认可用性")}
	}
	if isCFMitigatedChallenge(resp.hdr) || hasStrongChatGPTChallenge(lower) {
		return chatGPTRegionEvidence{reason: "challenge_or_forbidden", err: fmt.Errorf("ChatGPT 接口受限或遇到验证，无法确认地区可用性")}
	}
	if country, blocked := chatGPTExplicitBlockKind(lower); blocked {
		// 明确锁区不依赖 trace；已可用的 trace 可补充地区，慢 trace 不阻塞结论。
		readTrace(false)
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
	// 国家冲突/缺国家回退需要 trace，但只等待短的可选证据窗口。
	readTrace(true)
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
		// Unknown business errors are not durable node conclusions; leave them
		// retryable instead of pinning them in the per-node singleflight cache.
		cacheable := ctx.Err() == nil && (d.passed || d.shellOK || d.locked || d.blocked ||
			(d.reason != "business_error" && !isTransientNetError(d.err)))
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

func isForeignChatGPTRedirect(code int, hdr http.Header, finalURL string) bool {
	if finalURL != "" && !chatGPTSameWebHost(finalURL) {
		return true
	}
	if code < 300 || code >= 400 {
		return false
	}
	loc := strings.TrimSpace(hdr.Get("Location"))
	if loc == "" {
		return false
	}
	ref, err := url.Parse(loc)
	if err != nil {
		return true
	}
	target := ref
	if finalURL != "" {
		if base, baseErr := url.Parse(finalURL); baseErr == nil {
			target = base.ResolveReference(ref)
		}
	}
	return !chatGPTSameWebHost(target.String())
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
	// Challenge words may be embedded in the application's inline i18n or
	// bootstrap payload. The caller must handle an actual challenge response
	// separately; this predicate only recognizes the application shell shape.
	if !strings.Contains(lower, "chatgpt") {
		return false
	}
	for _, tok := range []string{"cdn.oaistatic.com", "__remixcontext", "__next_data__", `id="root"`, "<title>chatgpt", "auth.openai.com", "data-build="} {
		if strings.Contains(lower, tok) {
			return true
		}
	}
	return false
}

var (
	reChatGPTScriptBlock = regexp.MustCompile(`(?is)<script\b[^>]*>.*?</script\s*>`)
	reChatGPTStyleBlock  = regexp.MustCompile(`(?is)<style\b[^>]*>.*?</style\s*>`)
	reChatGPTHTMLComment = regexp.MustCompile(`(?s)<!--.*?-->`)
)

// chatGPTDocumentVisibleText removes non-visible bootstrap payloads before
// applying challenge/block vocabulary. A real challenge title or body remains
// visible even when the response also contains application-shell markers.
func chatGPTDocumentVisibleText(lower string) string {
	text := reChatGPTScriptBlock.ReplaceAllString(lower, "")
	text = reChatGPTStyleBlock.ReplaceAllString(text, "")
	return reChatGPTHTMLComment.ReplaceAllString(text, "")
}

func chatGPTLockedWebEvidence(kind string, source string) chatGPTWebEvidence {
	reason := "unsupported_region"
	if kind == "ip" {
		reason = "ip_blocked"
	}
	return chatGPTWebEvidence{locked: true, reason: reason, err: fmt.Errorf("ChatGPT %s返回明确限制（%s）", source, reason)}
}

// chatGTPSessionErrorField reports a non-empty business error field in a
// successful JSON envelope. Known success codes are not errors; in particular,
// a session response may legitimately carry code=200 or code="OK".
func chatGTPSessionErrorField(field string, raw json.RawMessage) bool {
	s := strings.ToLower(strings.TrimSpace(string(raw)))
	if s == "" || s == "null" {
		return false
	}
	if field == "error" {
		switch s {
		case `""`, "false", "0", `"0"`:
			return false
		default:
			return true
		}
	}
	switch s {
	case "0", "200", `"0"`, `"200"`, `"ok"`, `"success"`, "false":
		return false
	default:
		return true
	}
}

func chatGPTBrowserSecHeaders() map[string]string {
	return map[string]string{
		"Sec-Ch-Ua":          `"Not(A:Brand";v="99", "Google Chrome";v="133", "Chromium";v="133"`,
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
	code, hdr, body, finalURL, err := doRequestReadHeaders(ctx, cli, http.MethodGet, chatGPTSessionURL, sessionHeaders, nil, 256*1024)
	if err != nil {
		reason := "session_request_error"
		if errors.Is(err, context.DeadlineExceeded) || isTimeoutErr(err) {
			reason = "session_timeout"
		}
		return chatGPTWebEvidence{reason: reason, err: fmt.Errorf("ChatGPT 网页会话探测未完成: %w", err)}
	}
	lower := strings.ToLower(string(body))
	if isForeignChatGPTRedirect(code, hdr, finalURL) {
		return chatGPTWebEvidence{reason: "session_foreign_redirect", err: fmt.Errorf("ChatGPT 会话接口重定向到非官方主机")}
	}
	if code == http.StatusTooManyRequests {
		return chatGPTWebEvidence{blocked: true, reason: "rate_limited", err: fmt.Errorf("ChatGPT 网页会话接口 HTTP 429，边缘限流")}
	}
	// A successful JSON object or an application-shell HTML document can contain
	// challenge strings in unrelated fields. cf-mitigated is always authoritative;
	// full-text challenge matching is only safe for non-shell responses.
	appShell := code == http.StatusOK && !json.Valid(body) && looksLikeChatGPTDocument(lower)
	challengeText := lower
	if appShell {
		challengeText = chatGPTDocumentVisibleText(lower)
	}
	if isCFMitigatedChallenge(hdr) || ((code != http.StatusOK || !json.Valid(body)) && hasStrongChatGPTChallenge(challengeText)) {
		return chatGPTWebEvidence{blocked: true, reason: "challenge", err: fmt.Errorf("ChatGPT 网页会话接口返回验证页")}
	}
	if code == http.StatusOK {
		var obj map[string]json.RawMessage
		if json.Unmarshal(body, &obj) == nil && obj != nil {
			// 200 合法 JSON：只检查 error / code 字段，不把正常负载里的普通字段当限制。
			for _, field := range []string{"error", "code"} {
				if raw, present := obj[field]; present {
					if kind, ok := chatGPTExplicitBlockKind(strings.ToLower(string(raw))); ok {
						return chatGPTLockedWebEvidence(kind, "网页会话接口")
					}
					if chatGTPSessionErrorField(field, raw) {
						return chatGPTWebEvidence{reason: "business_error", err: fmt.Errorf("ChatGPT 网页会话接口返回业务错误，无法确认可用性")}
					}
				}
			}
			return chatGPTWebEvidence{passed: true, reason: "session_ok"}
		}
		if kind, ok := chatGPTExplicitBlockKind(challengeText); ok {
			return chatGPTLockedWebEvidence(kind, "网页会话接口")
		}
		if hasChatGPTChallenge(challengeText) {
			return chatGPTWebEvidence{blocked: true, reason: "challenge", err: fmt.Errorf("ChatGPT 网页会话接口返回验证页")}
		}
		// 200 但非 JSON：可能是端点形态变化，回退首页文档复核，不直接判锁定。
	} else {
		if kind, ok := chatGPTExplicitBlockKind(lower); ok {
			return chatGPTLockedWebEvidence(kind, "网页会话接口")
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
	docCode, docHdr, docBody, docURL, docTruncated, docErr := doRequestReadHeadersTruncated(ctx, cli, http.MethodGet, chatGPTHomeURL, docHeaders, nil, 768*1024)
	if docErr != nil {
		reason := "session_unverified"
		if errors.Is(docErr, context.DeadlineExceeded) || isTimeoutErr(docErr) {
			reason = "session_timeout"
		}
		return chatGPTWebEvidence{reason: reason, err: fmt.Errorf("ChatGPT 会话接口 HTTP %d 非结论响应，首页复核失败: %w", code, docErr)}
	}
	docLower := strings.ToLower(string(docBody))
	if isForeignChatGPTRedirect(docCode, docHdr, docURL) {
		return chatGPTWebEvidence{reason: "session_foreign_redirect", err: fmt.Errorf("ChatGPT 首页重定向到非官方主机")}
	}
	docMitigated := isCFMitigatedChallenge(docHdr)
	shell := docCode == http.StatusOK && !docMitigated && looksLikeChatGPTDocument(docLower)
	docChallengeText := docLower
	if shell {
		docChallengeText = chatGPTDocumentVisibleText(docLower)
	}
	if docCode == http.StatusTooManyRequests {
		return chatGPTWebEvidence{blocked: true, reason: "rate_limited", err: fmt.Errorf("ChatGPT 首页 HTTP 429，边缘限流")}
	}
	if docMitigated || hasStrongChatGPTChallenge(docChallengeText) {
		return chatGPTWebEvidence{blocked: true, reason: "challenge", err: fmt.Errorf("ChatGPT 首页返回验证页")}
	}
	if kind, ok := chatGPTExplicitBlockKind(docChallengeText); ok {
		return chatGPTLockedWebEvidence(kind, "首页")
	}
	if docCode == http.StatusForbidden || hasChatGPTChallenge(docChallengeText) {
		return chatGPTWebEvidence{blocked: true, reason: "challenge", err: fmt.Errorf("ChatGPT 会话接口 HTTP %d，首页被验证或风控拦截（HTTP %d）", code, docCode)}
	}
	if docTruncated {
		// A truncated application shell is not a complete document-only
		// proof. Check truncation before accepting shellOK.
		return chatGPTWebEvidence{reason: "session_unverified", err: fmt.Errorf("ChatGPT 会话接口 HTTP %d，首页复核响应超过读取上限被截断: %w", code, io.ErrUnexpectedEOF)}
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
//   - √：地区受支持且首页文档壳可达（会话端点未确认）；备注“风控未验证”仅保留在诊断信息中。
//   - -（风控）：地区受支持，但 chatgpt.com 会话/首页明确返回 403、cf-mitigated 验证页或 429 限流。
//   - -（错误/未确认）：会话与首页均超时、请求失败、外跳或返回非结论响应，不再兜底为 √。
//   - ×：OpenAI 明确返回不支持国家/地区、合规国家在不支持名单或明确 IP/代理限制。
func detectChatGPTWeb(ctx context.Context, env *SharedEnv) Result {
	regCh := make(chan chatGPTRegionEvidence, 1)
	goSafeSend(regCh, chatGPTRegionEvidence{reason: "request_error", err: fmt.Errorf("地区探测异常")}, func() chatGPTRegionEvidence { return env.assessChatGPTRegion(ctx) })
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
	if web.shellOK {
		return Result{
			Status:       StatusUnlocked,
			Region:       reg.region,
			RegionSource: reg.regionSource,
			Note:         "风控未验证",
			Evidence:     reg.evidence + "；ChatGPT 首页可达，会话端点未确认",
			Reason:       "document_only",
		}
	}
	reason := web.reason
	if reason == "" {
		reason = "session_unverified"
	}
	err := web.err
	if err == nil {
		err = fmt.Errorf("ChatGPT 网页会话未完成验证，无法确认可用性")
	}
	return Result{
		Status:       StatusError,
		Region:       reg.region,
		RegionSource: reg.regionSource,
		Reason:       reason,
		Err:          err,
	}
}

func validOpenAIRegion(region string) bool {
	// A two-letter shape is not enough: ZZ and other unassigned codes must
	// not become positive region evidence.
	return validISOAlpha2(region)
}

const geminiAnonConsentCookie = "SOCS=CAESEwgDEgk0ODE3Nzk3MjQaAmVuIAEaBgiA_LyaBg; CONSENT=YES+cb.20220301-11-p0.en+FX+700"

// detectGemini 检测 Google Gemini Web 版出口可用性与页面政策地区（ISO-3）。
//
// 证据纪律：
//   - 先确证 Google Gemini 页面身份（BoQ/Wiz 壳或 Gemini 标题/官方页特征），裸数组文本不定性；
//   - 页面明确给出 Gemini 专属地区不可用/不支持文案 → ×（主正则与功能标不覆盖该显式结论）；
//   - 支持地区（含 EU 标记为 false）以页面政策地区判 √，但独立 Google/边缘证据若明确指向受限区则归冲突 -；
//   - 受限区候选（主正则同样适用）：功能标双真/单真先按 #213 归 suspect/contradictory；否则需第二独立
//     信号印证（policies.google.com 或 CF 边缘同国），或至少不与已知非受限独立信号冲突；与独立非受限
//     Google/边缘国家冲突时归 region_conflict（-），绝不因单次无锚定正则命中 CHN/IRN/RUS 直接整批判 ×；
//   - /app 与 / 结论互斥、页内出现多个不同有效国家且无法消歧、/sorry/、429、consent 或传输失败均不猜结论。
func detectGemini(ctx context.Context, env *SharedEnv) Result {
	targets := []string{"https://gemini.google.com/app", "https://gemini.google.com/"}
	waveCtx, cancelWave := context.WithCancel(ctx)
	defer cancelWave()
	type probeItem struct {
		idx int
		o   geminiPageOutcome
	}
	ch := make(chan probeItem, len(targets))
	for i, target := range targets {
		idx, target := i, target
		goSafeSend(ch, probeItem{idx: idx, o: geminiInconclusive("request_error", fmt.Errorf("页面探测异常"))}, func() probeItem {
			o := probeGeminiPage(waveCtx, env, target)
			if waveCtx.Err() != nil && ctx.Err() == nil && o.result.Reason == "request_error" && !o.conclusive {
				o = geminiInconclusive("skipped", nil)
			}
			return probeItem{idx: idx, o: o}
		})
	}
	ordered := make([]geminiPageOutcome, len(targets))
	var grace *time.Timer
	var graceC <-chan time.Time
	doneC := ctx.Done()
	defer func() {
		if grace != nil {
			grace.Stop()
		}
	}()
	for remaining := len(targets); remaining > 0; {
		select {
		case item := <-ch:
			remaining--
			ordered[item.idx] = item.o
			cand, _ := item.o.candidate()
			if item.o.conclusive && item.o.result.Status == StatusLocked && item.o.explicitUnavailable {
				cancelWave()
			} else if grace == nil && (item.o.result.Reason == "parsed" && cand != "" || item.o.result.Reason == "bot_detected") {
				// 主/次页已拿到可解析政策地区（或明确验证页）时，给另一页 1500ms 交叉窗口：
				// Gemini 匿名页约 900KB，高延迟节点下双页差值常超过 400ms（实测可见 >2s），
				// 适度放宽避免过早取消次页导致丢掉交叉证据，同时不让慢速次页拖满整个 attemptCtx。
				grace = time.NewTimer(1500 * time.Millisecond)
				graceC = grace.C
			}
		case <-graceC:
			graceC = nil
			cancelWave()
		case <-doneC:
			doneC = nil
			cancelWave()
		}
	}
	app, root := ordered[0], ordered[1]
	return evaluateGeminiPages(ctx, env, app, root)
}

type geminiRegionMatches struct {
	first    string
	rawFirst string
	rawCount int
	matches  int
	distinct int
	codes    []string // 最多记录前 4 个去重有效码，仅供内部消歧与计数
}

type geminiPageOutcome struct {
	result              Result
	conclusive          bool
	pageKind            string // shell / marketing / none / -
	main                geminiRegionMatches
	alt                 geminiRegionMatches
	edState             string // true / false / missing
	xgState             string // true / false / missing
	explicitUnavailable bool
	bytesBucket         string
}

func geminiInconclusive(reason string, err error) geminiPageOutcome {
	return geminiInconclusiveRegion(reason, "", err)
}

// geminiInconclusiveRegion 在不确定结论里保留页面自报地区，供诊断统计
// 「页面地区 vs 落地地区」分布；该字段不参与 CSV 输出。
func geminiInconclusiveRegion(reason, pageRegion string, err error) geminiPageOutcome {
	return geminiPageOutcome{
		result:      Result{Status: StatusError, Reason: reason, PageRegion: pageRegion, Err: err},
		pageKind:    "-",
		edState:     "missing",
		xgState:     "missing",
		bytesBucket: "none",
	}
}

func collectGeminiRegions(re *regexp.Regexp, body []byte) geminiRegionMatches {
	var out geminiRegionMatches
	seen := make(map[string]bool, 2)
	for _, m := range re.FindAllSubmatch(body, -1) {
		code := string(m[1])
		out.rawCount++
		if out.rawFirst == "" {
			out.rawFirst = code
		}
		if _, ok := exactISOAlpha3(code); !ok {
			continue
		}
		out.matches++
		if !seen[code] {
			seen[code] = true
			if out.first == "" {
				out.first = code
			}
			if len(out.codes) < 4 {
				out.codes = append(out.codes, code)
			}
		}
	}
	out.distinct = len(seen)
	return out
}

func isGeminiPageHost(host string) bool {
	switch strings.ToLower(strings.TrimSpace(host)) {
	case "gemini.google.com", "www.google.com", "accounts.google.com", "consent.google.com", "support.google.com", "gstatic.com", "www.gstatic.com":
		return true
	}
	return false
}

var reGeminiTitleTag = regexp.MustCompile(`(?is)<title\b[^>]*>[^<]*gemini[^<]*</title>`)

func classifyGeminiPageIdentity(lower string) string {
	hasGeminiName := strings.Contains(lower, "gemini")
	hasBardShell := strings.Contains(lower, "bardchatui") || strings.Contains(lower, "boq_bard")
	if (hasBardShell || strings.Contains(lower, "wiz_global_data") || strings.Contains(lower, "snlm0e") || strings.Contains(lower, "fdrfje")) &&
		(hasGeminiName || hasBardShell) {
		return "shell"
	}
	head := lower
	if i := strings.Index(lower, "</head>"); i >= 0 {
		head = lower[:i]
	}
	if reGeminiTitleTag.MatchString(head) ||
		strings.Contains(head, `property="og:title"`) && strings.Contains(head, "gemini") ||
		strings.Contains(head, `property="og:site_name"`) && strings.Contains(head, "gemini") ||
		hasGeminiName && strings.Contains(lower, "support.google.com/gemini") {
		return "marketing"
	}
	return "none"
}

func normalizeGeminiApostrophes(lower string) string {
	if !strings.Contains(lower, "isn") && !strings.Contains(lower, "&#39;") {
		return lower
	}
	r := strings.NewReplacer("’", "'", "&#39;", "'", "&#x27;", "'", `\'`, "'")
	return r.Replace(lower)
}

func probeGeminiPage(ctx context.Context, env *SharedEnv, target string) geminiPageOutcome {
	var botDetected, consentRedirect, unsafeRedirect bool
	cli := &http.Client{
		Transport: env.BrowserTransport(),
		Timeout:   0,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return http.ErrUseLastResponse
			}
			host := strings.ToLower(req.URL.Hostname())
			if !strings.EqualFold(req.URL.Scheme, "https") || req.URL.User != nil ||
				(req.URL.Port() != "" && req.URL.Port() != "443") || !isGeminiPageHost(host) {
				unsafeRedirect = true
				return http.ErrUseLastResponse
			}
			if strings.Contains(req.URL.Path, "/sorry/") || strings.Contains(req.URL.Path, "/sorry") {
				botDetected = true
				return http.ErrUseLastResponse
			}
			if host == "consent.google.com" {
				consentRedirect = true
				return http.ErrUseLastResponse
			}
			return nil
		},
	}
	headers := map[string]string{
		"Accept":          "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
		"Accept-Language": "en-US,en;q=0.9",
		"Cookie":          geminiAnonConsentCookie,
	}
	code, body, finalURL, err := doRequestRead(ctx, cli, http.MethodGet, target, headers, nil, 4*1024*1024)
	if err != nil {
		reason := "request_error"
		if errors.Is(err, context.Canceled) && ctx.Err() == nil {
			reason = "skipped"
			err = nil
		}
		return geminiInconclusive(reason, err)
	}
	u, parseErr := url.Parse(finalURL)
	finalHost := ""
	finalPath := ""
	if parseErr == nil && u != nil {
		finalHost = strings.ToLower(u.Hostname())
		finalPath = u.Path
	}
	lower := strings.ToLower(string(body))
	if unsafeRedirect {
		return geminiInconclusive("foreign_redirect", fmt.Errorf("Gemini 重定向到不安全地址，无法确认可用性"))
	}
	if botDetected || strings.Contains(finalPath, "/sorry") || geminiSorryOrCaptcha(lower) {
		o := geminiInconclusive("bot_detected", fmt.Errorf("Gemini 返回 Google /sorry/ 或人机验证页，无法确认可用性"))
		o.bytesBucket = sizeBucket(len(body))
		return o
	}
	if consentRedirect || finalHost == "consent.google.com" || strings.Contains(finalHost, "consent.google.") {
		o := geminiInconclusive("consent_redirect", fmt.Errorf("Gemini 重定向到 Google 同意页，无法确认可用性"))
		o.bytesBucket = sizeBucket(len(body))
		return o
	}
	if code == http.StatusTooManyRequests {
		o := geminiInconclusive("rate_limited", fmt.Errorf("Gemini HTTP 429，无法确认可用性"))
		o.bytesBucket = sizeBucket(len(body))
		return o
	}
	if parseErr != nil || finalHost == "" || !isGeminiPageHost(finalHost) {
		return geminiInconclusive("foreign_redirect", fmt.Errorf("Gemini 重定向到其他站点，无法确认可用性"))
	}
	if finalHost == "accounts.google.com" {
		o := geminiInconclusive("signin_redirect", fmt.Errorf("Gemini /app 跳转账号登录页，缺少匿名政策地区"))
		o.bytesBucket = sizeBucket(len(body))
		return o
	}
	if code != http.StatusOK {
		o := geminiInconclusive("http_error", fmt.Errorf("Gemini HTTP %d，无法判断地区限制", code))
		o.bytesBucket = sizeBucket(len(body))
		return o
	}
	if finalHost != "gemini.google.com" {
		return geminiInconclusive("foreign_redirect", fmt.Errorf("Gemini 落到非 Gemini 主机 %s，无法确认可用性", finalHost))
	}
	if strings.Contains(lower, "cf_chl") || strings.Contains(lower, "just a moment") {
		o := geminiInconclusive("challenge", fmt.Errorf("Gemini 返回验证页，无法确认可用性"))
		o.bytesBucket = sizeBucket(len(body))
		return o
	}

	kind := classifyGeminiPageIdentity(lower)
	o := geminiPageOutcome{
		pageKind:    kind,
		main:        collectGeminiRegions(reGeminiRegion, body),
		alt:         collectGeminiRegions(reGeminiRegionAlt, body),
		edState:     geminiFlagStateAny(reGeminiEdHLke, reGeminiEdHLkeJSON, body),
		xgState:     geminiFlagStateAny(reGeminiXgpeRd, reGeminiXgpeRdJSON, body),
		bytesBucket: sizeBucket(len(body)),
	}
	o.explicitUnavailable = geminiUnavailableText(normalizeGeminiApostrophes(lower))
	if kind == "none" {
		o.result = Result{Status: StatusError, Reason: "insufficient_evidence", Err: fmt.Errorf("响应缺少 Gemini 页面身份，拒绝仅凭数组文本定性")}
		return o
	}
	cand, _ := o.candidate()
	o.result = Result{Status: StatusError, Reason: "parsed", PageRegion: cand, Err: nil}
	if o.explicitUnavailable {
		o.conclusive = true
		o.result = Result{
			Status:       StatusLocked,
			Region:       cand,
			PageRegion:   cand,
			Evidence:     "Gemini 页面明确声明当前国家/地区不可用或不支持",
			Reason:       "policy_region_blocked",
			RegionSource: "gemini_page_text",
		}
	}
	return o
}

func geminiSorryOrCaptcha(lower string) bool {
	if strings.Contains(lower, "our systems have detected unusual traffic") ||
		strings.Contains(lower, "unusual traffic from your computer network") ||
		strings.Contains(lower, `id="captcha-form"`) ||
		strings.Contains(lower, "/sorry/index") {
		return true
	}
	return strings.Contains(lower, "recaptcha") && strings.Contains(lower, "not a robot") &&
		strings.Contains(lower, "google")
}

// candidate 返回页内首选有效 ISO-3 与来源枚举：
// both / main / alt / main_alt_split / main_multi / alt_multi / none。
func (o geminiPageOutcome) candidate() (region, src string) {
	m, a := o.main, o.alt
	switch {
	case m.distinct == 1 && a.distinct == 1:
		if m.first == a.first {
			return m.first, "both"
		}
		return m.first, "main_alt_split"
	case m.distinct == 1:
		if a.distinct > 1 {
			return m.first, "main_alt_multi"
		}
		return m.first, "main"
	case m.distinct > 1:
		if a.distinct == 1 {
			for _, c := range m.codes {
				if c == a.first {
					return a.first, "alt_in_main_multi"
				}
			}
			return m.first, "main_multi"
		}
		return m.first, "main_multi"
	case a.distinct == 1:
		return a.first, "alt"
	case a.distinct > 1:
		return a.first, "alt_multi"
	default:
		return "", "none"
	}
}

func geminiFlagShort(s string) string {
	switch s {
	case "true":
		return "t"
	case "false":
		return "f"
	default:
		return "m"
	}
}

func geminiCodeOrDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func (o geminiPageOutcome) diagToken(label string) string {
	if o.result.Reason != "parsed" && !o.conclusive {
		bb := o.bytesBucket
		if bb == "" {
			bb = "none"
		}
		r := o.result.Reason
		if r == "" {
			r = "none"
		}
		return label + ":" + r + "." + bb
	}
	cand, src := o.candidate()
	return fmt.Sprintf("%s:%s/%s/%s.m%d.%d.a%d.%d.ed%s.xg%s.%s",
		label, o.pageKind, src, geminiCodeOrDash(cand),
		o.main.matches, min(o.main.distinct, 9), o.alt.matches, min(o.alt.distinct, 9),
		geminiFlagShort(o.edState), geminiFlagShort(o.xgState), o.bytesBucket)
}

type geminiCrossSignals struct {
	checked     bool
	landingCC   string
	googleCC    string
	googleA3    string
	googleDist  int
	googleState string // ok / ambiguous / error / unchecked
	cfCC        string
}

func (x geminiCrossSignals) diagToken() string {
	gs := x.googleState
	if gs == "" {
		gs = "unchecked"
	}
	g := geminiCodeOrDash(x.googleCC)
	if gs == "ambiguous" {
		g = "ambig"
	} else if gs == "error" {
		g = "err"
	}
	return fmt.Sprintf("cross:land=%s.gpol=%s.d%d.cf=%s",
		geminiCodeOrDash(x.landingCC), g, min(x.googleDist, 9), geminiCodeOrDash(x.cfCC))
}

func evaluateGeminiPages(ctx context.Context, env *SharedEnv, app, root geminiPageOutcome) Result {
	attach := func(r Result) Result {
		if r.Evidence == "" {
			r.Evidence = "Gemini 匿名页面证据不足"
		}
		r.Evidence += " [" + app.diagToken("app") + " " + root.diagToken("root") + "]"
		return r
	}

	// 1) 显式 Gemini 不可用/不支持文案优先；若两页均出结论且一锁一解则按冲突处理。
	if app.conclusive && root.conclusive && app.result.Status != root.result.Status {
		r := Result{Status: StatusError, Reason: "contradictory_pages", PageRegion: firstNonEmpty(app.result.PageRegion, root.result.PageRegion),
			Err: fmt.Errorf("Gemini /app 与 / 给出相反结论")}
		return attach(r)
	}
	if app.conclusive && app.result.Status == StatusLocked {
		return attach(app.result)
	}
	if root.conclusive && root.result.Status == StatusLocked {
		return attach(root.result)
	}

	appCand, appSrc := app.candidate()
	rootCand, rootSrc := root.candidate()
	appParsed := app.result.Reason == "parsed" && appCand != ""
	rootParsed := root.result.Reason == "parsed" && rootCand != ""

	if !appParsed && !rootParsed {
		best := preferGeminiInconclusive(app, root)
		if best.result.Reason == "parsed" || best.conclusive {
			best = geminiInconclusive("no_region", fmt.Errorf("Gemini 页面缺少有效政策地区字段"))
			best.pageKind = app.pageKind
		}
		rawInvalid := firstNonEmpty(
			invalidGeminiRaw(app.main), invalidGeminiRaw(app.alt),
			invalidGeminiRaw(root.main), invalidGeminiRaw(root.alt),
		)
		if rawInvalid != "" {
			best = geminiInconclusiveRegion("invalid_region", rawInvalid, fmt.Errorf("Gemini 页面地区代码无效"))
			best.pageKind, best.main, best.alt = app.pageKind, app.main, app.alt
		} else if best.result.Reason == "parsed" || best.result.Reason == "insufficient_evidence" &&
			(app.pageKind == "shell" || app.pageKind == "marketing" || root.pageKind == "shell" || root.pageKind == "marketing") {
			best = geminiInconclusiveRegion("no_region", "", fmt.Errorf("Gemini 页面缺少有效政策地区字段"))
			best.pageKind, best.main, best.alt = app.pageKind, app.main, app.alt
			best.edState, best.xgState, best.bytesBucket = app.edState, app.xgState, app.bytesBucket
		}
		return attach(best.result)
	}

	primary, secondary := app, root
	cand, src := appCand, appSrc
	if !appParsed {
		primary, secondary = root, app
		cand, src = rootCand, rootSrc
	} else if rootParsed && rootCand == appCand && geminiSrcRank(rootSrc) > geminiSrcRank(src) {
		src = "both"
	}

	country, validCountry := exactISOAlpha3(cand)
	landingCC := strings.ToUpper(strings.TrimSpace(env.LandingCountry))
	if !validISOAlpha2(landingCC) {
		landingCC = ""
	}
	candCC := ""
	if validCountry {
		candCC = country.Alpha2()
	}

	needCross := (src != "main" && src != "both") ||
		(appParsed && rootParsed && appCand != rootCand) ||
		!validCountry ||
		(landingCC != "" && landingCC != candCC) ||
		geminiBlockedAlpha3[cand] || (landingCC != "" && geminiBlockedAlpha2[landingCC])

	cross := geminiCrossSignals{landingCC: landingCC, googleState: "unchecked"}
	if needCross {
		cross.checked = true
		// CF trace 与 Google 自识别国家并发交叉核验（CF trace 与 ChatGPT 单飞共享，通常已缓存）。
		type googleCrossRes struct {
			ev  googleGeoEvidence
			err error
		}
		traceCh := make(chan string, 1)
		googleCh := make(chan googleCrossRes, 1)
		goSafeSend(traceCh, "", func() string {
			loc, err := env.getChatGPTTrace(ctx)
			if err != nil || !validISOAlpha2(loc) {
				return ""
			}
			return strings.ToUpper(loc)
		})
		goSafeSend(googleCh, googleCrossRes{}, func() googleCrossRes {
			ev, err := env.getGoogleCountryEvidence(ctx)
			return googleCrossRes{ev: ev, err: err}
		})
		cross.cfCC = <-traceCh
		g := <-googleCh
		if g.ev.distinct > 0 || g.err == nil {
			cross.googleDist = g.ev.distinct
			switch {
			case g.ev.alpha2 != "":
				cross.googleCC, cross.googleA3, cross.googleState = g.ev.alpha2, g.ev.alpha3, "ok"
			case g.ev.distinct > 1:
				cross.googleState = "ambiguous"
			default:
				cross.googleState = "error"
			}
		} else {
			cross.googleState = "error"
		}
	}

	finish := func(r Result) Result {
		if r.Evidence == "" {
			r.Evidence = "Gemini 匿名页面证据不足"
		}
		r.Evidence += " [" + app.diagToken("app") + " " + root.diagToken("root") + " " + cross.diagToken() + "]"
		return r
	}
	conflict := func(reason string, err error) Result {
		r := Result{Status: StatusError, Reason: reason, PageRegion: cand, RegionSource: "gemini_page", Err: err}
		if r.Reason == "request_error" || r.Reason == "region_conflict" || r.Reason == "suspect_region" || r.Reason == "contradictory_flags" || r.Reason == "region_ambiguous" || r.Reason == "contradictory_pages" {
			r.Region = ""
		}
		return finish(r)
	}

	if !validCountry {
		return conflict("invalid_region", fmt.Errorf("Gemini 页面地区代码无效"))
	}
	if appParsed && rootParsed && appCand != rootCand {
		if geminiBlockedAlpha3[appCand] != geminiBlockedAlpha3[rootCand] {
			// 双页在「是否受限」上互斥：即便 policies 支持其中一页，也说明另一页取数受实验/静态表干扰。
			return conflict("contradictory_pages", fmt.Errorf("Gemini /app(%s) 与 /(%s) 在受限属性上冲突", appCand, rootCand))
		}
		// 两页国家不同不能仅因同属支持/受限而任选其一。独立信号必须全部指向
		// 同一个候选国，才能继续沿用该页的功能标记和地区结论。
		confirmed := ""
		for _, candidate := range []string{appCand, rootCand} {
			candidateCC := ""
			if c, ok := exactISOAlpha3(candidate); ok {
				candidateCC = c.Alpha2()
			}
			matched, consistent := false, true
			for _, signal := range []string{cross.googleA3, cross.googleCC, cross.cfCC} {
				if signal == "" {
					continue
				}
				if signal == candidate || (candidateCC != "" && signal == candidateCC) {
					matched = true
				} else {
					consistent = false
				}
			}
			if matched && consistent {
				if confirmed != "" && confirmed != candidate {
					confirmed = ""
					break
				}
				confirmed = candidate
			}
		}
		if confirmed == "" {
			return conflict("region_conflict", fmt.Errorf("Gemini /app(%s) 与 /(%s) 的国家证据不一致", appCand, rootCand))
		}
		if confirmed != cand {
			cand = confirmed
			if confirmed == rootCand {
				primary, secondary = root, app
				src = rootSrc
			} else {
				primary, secondary = app, root
				src = appSrc
			}
			if c, ok := exactISOAlpha3(cand); ok {
				country, candCC = c, c.Alpha2()
			}
		}
	}

	switch src {
	case "main_alt_split", "main_multi", "alt_multi":
		return conflict("region_ambiguous", fmt.Errorf("Gemini 页内地区字段存在多值或主备正则分歧（%s）", src))
	case "main_alt_multi":
		// 主正则唯一而备正则有静态多值：需第二 Google 国家与主正则一致，且另一页不给出相反候选。
		corroborated := cross.googleA3 == cand || (cross.googleCC != "" && cross.googleCC == candCC)
		secCand, _ := secondary.candidate()
		if !corroborated || (secCand != "" && secCand != cand) {
			return conflict("region_ambiguous", fmt.Errorf("Gemini 备正则多值且主正则 %s 未获独立印证", cand))
		}
	}

	// 独立信号对「是否受限」给出相反证据时，主正则与备正则都不允许强行定性。
	if cross.googleCC != "" && geminiBlockedAlpha3[cand] != geminiBlockedAlpha2[cross.googleCC] {
		return conflict("region_conflict", fmt.Errorf("Gemini 页面地区 %s 与 Google policies 国家 %s 在受限属性上冲突", cand, cross.googleCC))
	}
	if cross.cfCC != "" && geminiBlockedAlpha3[cand] != geminiBlockedAlpha2[cross.cfCC] {
		// Google 与 Cloudflare 都是独立证据；有 Google 国家时也不能
		// 忽略边缘国家给出的相反受限属性。
		return conflict("region_conflict", fmt.Errorf("Gemini 页面地区 %s 与边缘国家 %s 在受限属性上冲突", cand, cross.cfCC))
	}

	edTrue, xgTrue := primary.edState == "true", primary.xgState == "true"
	if !geminiBlockedAlpha3[cand] {
		if landingCC != "" && geminiBlockedAlpha2[landingCC] && cross.googleCC != candCC && cross.cfCC != candCC && cross.googleA3 != cand {
			return conflict("region_conflict", fmt.Errorf("Gemini 页面支持区 %s 与落地受限国 %s 冲突且无独立印证", cand, landingCC))
		}
		reason := "gemini_region_ok"
		evidence := "Gemini 页面身份成立，政策地区在支持范围"
		if cross.googleA3 == cand {
			reason = "gemini_region_corroborated"
			evidence = "Gemini 页面政策地区与 Google policies 国家一致"
		}
		return finish(Result{Status: StatusUnlocked, Region: cand, PageRegion: cand, Reason: reason, Evidence: evidence, RegionSource: "gemini_page"})
	}

	// 受限名单内：保留 #213 的功能标纪律（双真可能已解封/Workspace，单真证据冲突）。
	if edTrue && xgTrue {
		return conflict("suspect_region", fmt.Errorf("Gemini 地区 %s 在受限名单但两项功能标记均为真，可能已解封或 Workspace 差异", cand))
	}
	if edTrue || xgTrue {
		return conflict("contradictory_flags", fmt.Errorf("Gemini 地区 %s 在受限名单但功能标记证据不一致", cand))
	}

	corroboratedBlocked := cross.googleA3 == cand ||
		(cross.googleCC != "" && cross.googleCC == candCC) ||
		cross.cfCC == candCC
	if corroboratedBlocked {
		evidence := geminiBlockedEvidence("Gemini 政策地区在受限名单且独立地区信号印证", cand)
		return finish(Result{Status: StatusLocked, Region: cand, PageRegion: cand, Reason: "policy_region_blocked", Evidence: evidence, RegionSource: "gemini_page"})
	}
	if src == "alt" || src == "alt_in_main_multi" {
		// 仅备正则给出受限区且无第二独立源印证：维持 #213 的保守处理；
		// 落地国本身即同一受限国时与 #213 一致判限制，落地国不同或缺失则保持未知。
		if landingCC == "" || landingCC != candCC || !geminiBlockedAlpha2[landingCC] {
			// 只有“同一个受限国家”才能支持备用正则的确定锁区；
			// 另一个受限国即使都在黑名单，也不能替代地区一致性印证。
			return conflict("suspect_region", fmt.Errorf("Gemini 备用正则提取到受限区 %s，缺少独立地区印证", cand))
		}
	}
	if landingCC != "" && !geminiBlockedAlpha2[landingCC] && landingCC != candCC {
		// 主正则同样受跨源保护：独立源均不可用时，落地国与页面受限属性相反则保持未知。
		return conflict("region_conflict", fmt.Errorf("Gemini 主地区 %s 与落地国家 %s 在受限属性上冲突，且缺少第二独立地区印证", cand, landingCC))
	}
	return finish(Result{
		Status:       StatusLocked,
		Region:       cand,
		PageRegion:   cand,
		Reason:       "policy_region_blocked",
		Evidence:     geminiBlockedEvidence("Gemini 页面政策地区在受限名单且功能标记未显示开放", cand),
		RegionSource: "gemini_page",
	})
}

func geminiBlockedEvidence(base, cand string) string {
	if cand == "CHN" {
		return base + "（中国大陆官方为 Workspace only）"
	}
	return fmt.Sprintf("%s（地区 %s）", base, cand)
}

func geminiSrcRank(src string) int {
	switch src {
	case "both":
		return 4
	case "main":
		return 3
	case "main_alt_multi", "alt_in_main_multi":
		return 2
	default:
		return 1
	}
}

func invalidGeminiRaw(m geminiRegionMatches) string {
	if m.rawCount > 0 && m.distinct == 0 {
		return m.rawFirst
	}
	return ""
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if v != "" {
			return v
		}
	}
	return ""
}

// preferGeminiInconclusive 两页均未结论时按信息含量择优，避免根路径的传输失败/取消
// 覆盖 /app 已拿到的风控、consent、无地区或身份不足等更具体原因。
func preferGeminiInconclusive(app, root geminiPageOutcome) geminiPageOutcome {
	rank := func(o geminiPageOutcome) int {
		switch o.result.Reason {
		case "region_conflict", "suspect_region", "contradictory_flags", "region_ambiguous", "contradictory_pages":
			return 90
		case "bot_detected", "rate_limited", "challenge":
			return 80
		case "consent_redirect", "signin_redirect":
			return 70
		case "invalid_region", "no_region":
			return 60
		case "insufficient_evidence":
			if o.pageKind == "none" && len(o.main.codes)+len(o.alt.codes) > 0 {
				return 55
			}
			return 50
		case "foreign_redirect":
			return 45
		case "http_error":
			return 40
		case "request_error":
			if o.result.Err != nil && !errors.Is(o.result.Err, context.Canceled) {
				return 30
			}
			return 10
		default: // skipped / none
			return 0
		}
	}
	if rank(root) > rank(app) {
		return root
	}
	return app
}

// geminiUnavailableText 页面按已知格式声明「Gemini 在本地区不可用 / 不支持」。
// 仅匹配 Gemini 专属文案（含官方社区实际提示 isn't currently supported in your country），
// 避免把通用 "not available in your country" 或其他 Google 产品提示误当依据。
func geminiUnavailableText(lowerBody string) bool {
	for _, marker := range []string{
		"gemini isn't available in your country",
		"gemini is not available in your country",
		"gemini isn't available in your region",
		"gemini is not available in your region",
		"gemini isn't available in this country",
		"gemini is not available in this country",
		"gemini isn't currently available in your country",
		"gemini is currently not available in your country",
		"gemini isn't available yet in your country",
		"gemini isn't available in your country yet",
		"gemini is not available yet in your country",
		"gemini isn't supported in your country",
		"gemini is not supported in your country",
		"gemini isn't currently supported in your country",
		"gemini is not currently supported in your country",
		"gemini isn't supported in your region",
		"gemini is not supported in your region",
		"gemini isn't currently supported in your region",
		"gemini is not currently supported in your region",
		"gemini is currently unavailable in your country",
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

// geminiFlagTrueAny 同时兼容旧数组式 [45700351,null,true,...] 与新 JSON 映射表
// \"45700351\":true / "45700351":true；任一格式给出 true 即为真。
func geminiFlagTrueAny(arrayRe, jsonRe *regexp.Regexp, body []byte) bool {
	return geminiFlagTrue(arrayRe, body) || geminiFlagTrue(jsonRe, body)
}

func geminiFlagStateAny(arrayRe, jsonRe *regexp.Regexp, body []byte) string {
	if geminiFlagTrueAny(arrayRe, jsonRe, body) {
		return "true"
	}
	for _, re := range []*regexp.Regexp{arrayRe, jsonRe} {
		if m := re.FindSubmatch(body); len(m) > 1 && string(m[1]) == "false" {
			return "false"
		}
	}
	return "missing"
}

// Claude API 地区探针与 bootstrap 地区核验
//
// 背景：claude.ai/login 对数据中心出口经常返回 Cloudflare 验证页（cf-mitigated: challenge /
// just a moment / cf_chl）。实测显示：
//   - GET api.anthropic.com/v1/models 不经过人机验证且无请求体，支持地区返 401 authentication_error，
//     受限地区/受限网络返 403 {"error":{"type":"forbidden","message":"Request not allowed"}}；
//   - GET claude.ai/api/bootstrap（Android 客户端请求头）在支持地区可直接返回 Anthropic
//     后端认定的 statsig.user.country，比外部 GeoIP 库和边缘 trace 更权威；在受限地区（已实测 HK）
//     则返回 HTTP 403 {"error":{"type":"permission_error","details":{"error_code":"region_unavailable"}}}。
const (
	claudeModelsURL     = "https://api.anthropic.com/v1/models"
	claudeBootstrapURL  = "https://claude.ai/api/bootstrap"
	claudeCodeUserAgent = "claude-cli/2.0.0 (external, cli)"
	claudeAndroidUA     = "Claude com.anthropic.claude/1.261023.20 (Android 30) Claude/1.261023.20"
)

var (
	reClaudeLocalePrefix    = regexp.MustCompile(`^[a-z]{2}(?:-[a-z]{2,4})?$`)
	errClaudeRegionRedirect = errors.New("claude redirected to official region-unavailable page")
)

func isCFMitigatedChallenge(hdr http.Header) bool {
	return strings.EqualFold(strings.TrimSpace(hdr.Get("cf-mitigated")), "challenge")
}

func isCFChallengeResponse(hdr http.Header, lowerBody string) bool {
	return isCFMitigatedChallenge(hdr) || strings.Contains(lowerBody, "just a moment") || strings.Contains(lowerBody, "cf_chl")
}

func isClaudeAPIForbiddenBlock(hdr http.Header, body []byte) bool {
	if isCFMitigatedChallenge(hdr) {
		return false
	}
	var parsed struct {
		Error struct {
			Type    string `json:"type"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if json.Unmarshal(body, &parsed) != nil {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(parsed.Error.Type), "forbidden") &&
		strings.EqualFold(strings.TrimSpace(parsed.Error.Message), "Request not allowed")
}

func isClaudeBootstrapRegionUnavailable(hdr http.Header, body []byte) bool {
	if isCFMitigatedChallenge(hdr) {
		return false
	}
	var parsed struct {
		Error struct {
			Type    string `json:"type"`
			Details struct {
				ErrorCode string `json:"error_code"`
			} `json:"details"`
		} `json:"error"`
	}
	if json.Unmarshal(body, &parsed) != nil {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(parsed.Error.Type), "permission_error") &&
		strings.EqualFold(strings.TrimSpace(parsed.Error.Details.ErrorCode), "region_unavailable")
}

type claudeBootstrapResult struct {
	country           string
	regionUnavailable bool
}

func isOfficialClaudeRegionBlockURL(u *url.URL) bool {
	if u == nil || !strings.EqualFold(u.Scheme, "https") {
		return false
	}
	if port := u.Port(); port != "" && port != "443" {
		return false
	}
	switch strings.ToLower(u.Hostname()) {
	case "claude.ai", "claude.com", "anthropic.com", "www.anthropic.com":
	default:
		return false
	}
	p := strings.TrimSuffix(strings.ToLower(u.Path), "/")
	if p == "/app-unavailable-in-region" {
		return true
	}
	// 兼容多语言路径变体，如 /ja/app-unavailable-in-region、/zh-cn/app-unavailable-in-region。
	if strings.HasSuffix(p, "/app-unavailable-in-region") {
		prefix := strings.TrimPrefix(strings.TrimSuffix(p, "/app-unavailable-in-region"), "/")
		return reClaudeLocalePrefix.MatchString(prefix)
	}
	return false
}

func applyClaudeRegion(r *Result, bootstrapCC, traceLoc string) {
	switch {
	case validISOAlpha2(bootstrapCC):
		r.Region = strings.ToUpper(strings.TrimSpace(bootstrapCC))
		r.RegionSource = "claude_bootstrap"
	case validISOAlpha2(traceLoc):
		r.Region = strings.ToUpper(strings.TrimSpace(traceLoc))
		r.RegionSource = "claude_trace"
	default:
		r.Region = ""
		r.RegionSource = ""
	}
}

// claudeUnresolvedStaticRegion reports whether a restricted edge region is
// still unresolved. An API authentication response alone must not wash that
// evidence white; only a backend country explicitly outside the static block
// list can override it.
func claudeUnresolvedStaticRegion(traceLoc, bootstrapCC string) bool {
	// bootstrap 是后端自身的地区证据，独立于边缘 trace。即使 trace 为空或
	// 来自支持区，明确受限的 bootstrap Country 也不能被 API 401 洗白。
	if bootstrapCC != "" && claudeBlockedCountries[bootstrapCC] {
		return true
	}
	return traceLoc != "" && claudeBlockedCountries[traceLoc] && bootstrapCC == ""
}

// probeClaudeBootstrap 读取 Anthropic 后端 /api/bootstrap：
//   - HTTP 200 JSON 提取 statsig.user.country 作为地区来源增强；
//   - HTTP 403 且含结构化 permission_error / region_unavailable（无 cf-mitigated）作为明确锁区证据。
//
// 其余情况或失败均返回空结构，不影响主判定。
func probeClaudeBootstrap(ctx context.Context, env *SharedEnv) claudeBootstrapResult {
	cli := env.NewClient(0)
	headers := map[string]string{
		"User-Agent":                claudeAndroidUA,
		"Anthropic-Client-Platform": "android",
		"Accept":                    "application/json",
	}
	code, hdr, body, finalURL, err := doRequestReadHeaders(ctx, cli, http.MethodGet, claudeBootstrapURL, headers, nil, 128*1024)
	if err != nil {
		return claudeBootstrapResult{}
	}
	if u, parseErr := url.Parse(finalURL); parseErr != nil || !strings.EqualFold(u.Hostname(), "claude.ai") {
		return claudeBootstrapResult{}
	}
	if isCFChallengeResponse(hdr, "") {
		return claudeBootstrapResult{}
	}
	if code == http.StatusForbidden {
		if isClaudeBootstrapRegionUnavailable(hdr, body) {
			return claudeBootstrapResult{regionUnavailable: true}
		}
		return claudeBootstrapResult{}
	}
	if code != http.StatusOK {
		return claudeBootstrapResult{}
	}
	var parsed struct {
		Statsig struct {
			User struct {
				Country string `json:"country"`
			} `json:"user"`
		} `json:"statsig"`
	}
	if json.Unmarshal(body, &parsed) != nil {
		return claudeBootstrapResult{}
	}
	cc := strings.ToUpper(strings.TrimSpace(parsed.Statsig.User.Country))
	if !validISOAlpha2(cc) {
		return claudeBootstrapResult{}
	}
	return claudeBootstrapResult{country: cc}
}

// probeClaudeAPIRegion 用无凭据 GET /v1/models 判定 Claude 支持地区 / 网络封锁。
// 返回值：StatusUnlocked（支持地区）/ StatusLocked（不支持地区或受限网络）/ StatusError（证据不足）。
func probeClaudeAPIRegion(ctx context.Context, env *SharedEnv) Result {
	cli := env.NewClient(3)
	headers := map[string]string{
		"anthropic-version": "2023-06-01",
		"User-Agent":        claudeCodeUserAgent,
	}
	code, hdr, body, finalURL, err := doRequestReadHeaders(ctx, cli, http.MethodGet, claudeModelsURL, headers, nil, 64*1024)
	if err != nil {
		return Result{Status: StatusError, Reason: "request_error", Err: err}
	}
	if u, parseErr := url.Parse(finalURL); parseErr != nil || !strings.EqualFold(u.Hostname(), "api.anthropic.com") {
		return Result{Status: StatusError, Reason: "foreign_redirect", Err: fmt.Errorf("Claude API 重定向到其他站点，无法确认可用性")}
	}
	lower := strings.ToLower(string(body))
	if isCFChallengeResponse(hdr, lower) {
		return Result{Status: StatusError, Reason: "challenge", Err: fmt.Errorf("Claude API 返回验证页，无法确认地区")}
	}

	// 不支持地区或受限网络：Anthropic 边缘返 403 {"error":{"type":"forbidden","message":"Request not allowed"}}。
	if code == http.StatusForbidden {
		if isClaudeAPIForbiddenBlock(hdr, body) {
			return Result{Status: StatusLocked, Evidence: "Claude API 边缘返回 Request not allowed（不支持地区或受限网络）", Reason: "api_region_or_ip_blocked"}
		}
		if strings.Contains(lower, "not available in your region") ||
			strings.Contains(lower, "unsupported_country_region_territory") ||
			strings.Contains(lower, "unsupported region") ||
			strings.Contains(lower, "not supported in your") {
			return Result{Status: StatusLocked, Evidence: "Claude API 边缘返回地区不支持", Reason: "api_region_blocked"}
		}
		// 403 但不是已知边缘拒绝结构：可能是 WAF/风控，不能当地区结论。
		return Result{Status: StatusError, Reason: "api_forbidden_ambiguous", Err: fmt.Errorf("Claude API 返回 403 但无明确拒绝证据")}
	}
	// 支持地区：鉴权在地区校验之后，无凭据稳定返回 401。
	if code == http.StatusUnauthorized ||
		(code == http.StatusBadRequest && strings.Contains(lower, "authentication_error")) {
		return Result{Status: StatusUnlocked, Evidence: "Claude API 允许该出口，返回鉴权错误而非地区限制", Reason: "api_region_allowed"}
	}
	if code == http.StatusTooManyRequests {
		return Result{Status: StatusError, Reason: "rate_limited", Err: fmt.Errorf("Claude API 返回 429，无法确认地区")}
	}
	return Result{Status: StatusError, Reason: "api_unexpected", Err: fmt.Errorf("Claude API HTTP %d，无法确认地区", code)}
}

// detectClaude 检测 Anthropic Claude 区域解锁情况。
// 仅在软风控（challenge）与静态受限地区交叉验证（static_region_inconclusive）时调用 API 与 bootstrap，
// 避免网页端硬封锁（web_hard_blocked）、外跳或错误响应被 API 洗白为 √。
func detectClaude(ctx context.Context, env *SharedEnv) Result {
	res, traceLoc := detectClaudeWebWithTrace(ctx, env)
	if res.Status != StatusError {
		applyClaudeRegion(&res, "", traceLoc)
		return res
	}
	if res.Reason != "challenge" && res.Reason != "static_region_inconclusive" {
		return res
	}

	workCtx, cancelWork := context.WithCancel(ctx)
	defer cancelWork()

	bootCh := make(chan claudeBootstrapResult, 1)
	apiCh := make(chan Result, 1)
	goSafeSend(bootCh, claudeBootstrapResult{}, func() claudeBootstrapResult { return probeClaudeBootstrap(workCtx, env) })
	goSafeSend(apiCh, Result{Status: StatusError, Reason: "request_error"}, func() Result { return probeClaudeAPIRegion(workCtx, env) })

	var (
		boot    claudeBootstrapResult
		api     Result
		gotBoot bool
		gotAPI  bool
		grace   *time.Timer
		graceC  <-chan time.Time
	)
	defer func() {
		if grace != nil {
			grace.Stop()
		}
	}()
	for !gotBoot || !gotAPI {
		select {
		case boot = <-bootCh:
			gotBoot = true
			if boot.regionUnavailable {
				// bootstrap 明确不可用时直接锁区，无需继续等待慢速 API 探针。
				cancelWork()
				gotAPI = true
			}
		case api = <-apiCh:
			gotAPI = true
			if res.Reason == "static_region_inconclusive" && api.Status == StatusLocked {
				cancelWork()
				gotBoot = true
			} else if !gotBoot && grace == nil {
				// API 已出结果时给 bootstrap 1500ms 交叉窗口，避免慢速 bootstrap 拖满整次超时。
				grace = time.NewTimer(1500 * time.Millisecond)
				graceC = grace.C
			}
		case <-graceC:
			graceC = nil
			cancelWork()
			gotBoot = true
		}
	}
	bootstrapCC := boot.country

	if res.Reason == "static_region_inconclusive" {
		if boot.regionUnavailable {
			locked := Result{
				Status:   StatusLocked,
				Reason:   "bootstrap_region_blocked",
				Evidence: "Claude /api/bootstrap 返回 region_unavailable（不支持地区）",
			}
			applyClaudeRegion(&locked, "", traceLoc)
			return locked
		}
		switch api.Status {
		case StatusLocked:
			applyClaudeRegion(&api, bootstrapCC, traceLoc)
			return api
		case StatusUnlocked:
			// 仅当 Anthropic 后端自身确认国家不在受限名单时，才覆盖陈旧 trace 放行。
			if bootstrapCC != "" && !claudeBlockedCountries[bootstrapCC] {
				return Result{
					Status:       StatusUnlocked,
					Region:       bootstrapCC,
					RegionSource: "claude_bootstrap",
					Reason:       "bootstrap_region_allowed",
					Evidence:     "Claude 登录页可达且 API 放行；backend statsig 地区确认支持（覆盖陈旧 trace）",
				}
			}
			conflict := Result{
				Status: StatusError,
				Reason: "region_conflict",
				Err:    fmt.Errorf("Claude 边缘地区 %s 在受限名单，但 API 返回 401 且后端地区未确认支持", traceLoc),
			}
			applyClaudeRegion(&conflict, bootstrapCC, traceLoc)
			return conflict
		default:
			applyClaudeRegion(&res, bootstrapCC, traceLoc)
			return res
		}
	}

	// challenge 分支：bootstrap 明确返回 region_unavailable 时直接判锁区，不被 API 401 洗白，
	// 也在 API 超时/429 时给出确定性结论。
	if boot.regionUnavailable {
		locked := Result{
			Status:   StatusLocked,
			Reason:   "bootstrap_region_blocked",
			Evidence: "Claude /api/bootstrap 返回 region_unavailable（不支持地区）",
		}
		applyClaudeRegion(&locked, "", traceLoc)
		return locked
	}
	// 否则 API 无结论时保留网页侧原始 challenge 原因。
	if api.Status == StatusError {
		return res
	}
	// A challenged page is not positive region evidence. If the edge region is
	// still restricted and bootstrap did not independently clear it, API 401
	// must produce a conflict rather than an unlocked result.
	if api.Status == StatusUnlocked && claudeUnresolvedStaticRegion(traceLoc, bootstrapCC) {
		conflict := Result{
			Status: StatusError,
			Reason: "region_conflict",
			Err:    fmt.Errorf("Claude 边缘地区 %s 在受限名单，但 API 返回 401 且后端地区未确认支持", traceLoc),
		}
		applyClaudeRegion(&conflict, bootstrapCC, traceLoc)
		return conflict
	}
	applyClaudeRegion(&api, bootstrapCC, traceLoc)
	if api.Status == StatusUnlocked {
		api.Evidence = "Claude API 允许该出口（返回鉴权错误而非地区限制）；网页端被风控拦截未验证"
		api.Note = "风控未验证"
	}
	return api
}

// Never send Claude browser headers to an untrusted redirect destination;
// short-circuit official app-unavailable-in-region redirects immediately.
func claudeRedirectPolicy(req *http.Request, via []*http.Request) error {
	if isOfficialClaudeRegionBlockURL(req.URL) {
		return errClaudeRegionRedirect
	}
	if len(via) >= 5 || !strings.EqualFold(req.URL.Scheme, "https") || (req.URL.Port() != "" && req.URL.Port() != "443") {
		return http.ErrUseLastResponse
	}
	if strings.EqualFold(req.URL.Hostname(), "claude.ai") {
		return nil
	}
	return http.ErrUseLastResponse
}

// detectClaudeWebWithTrace 走 claude.ai 网页登录页判定，同时带回合法的 Cloudflare trace 国家码。
func detectClaudeWebWithTrace(ctx context.Context, env *SharedEnv) (Result, string) {
	cli := env.NewBrowserClient(5)
	cli.CheckRedirect = claudeRedirectPolicy
	traceCtx, cancelTrace := context.WithCancel(ctx)
	defer cancelTrace()
	traceCh := make(chan string, 1)
	goSafeSend(traceCh, "", func() string {
		loc := strings.ToUpper(strings.TrimSpace(fetchCFTraceLoc(traceCtx, cli, "https://claude.ai/cdn-cgi/trace")))
		if !validISOAlpha2(loc) {
			return ""
		}
		return loc
	})
	headers := map[string]string{
		"Accept":                    "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
		"Sec-Ch-Ua":                 `"Not(A:Brand";v="99", "Google Chrome";v="133", "Chromium";v="133"`,
		"Sec-Ch-Ua-Mobile":          "?0",
		"Sec-Ch-Ua-Platform":        `"Windows"`,
		"Sec-Fetch-Dest":            "document",
		"Sec-Fetch-Mode":            "navigate",
		"Sec-Fetch-Site":            "none",
		"Sec-Fetch-User":            "?1",
		"Upgrade-Insecure-Requests": "1",
	}
	code, hdr, body, finalURL, truncated, err := doRequestReadHeadersTruncated(ctx, cli, http.MethodGet, "https://claude.ai/login", headers, nil, 2*1024*1024)
	if err != nil && !errors.Is(err, errClaudeRegionRedirect) {
		cancelTrace()
		return fmtErr(err), ""
	}
	traceLoc := ""
	if err == nil || errors.Is(err, errClaudeRegionRedirect) {
		// The login response is the primary evidence. Give the optional trace
		// a bounded grace window instead of letting a slow side request consume
		// the whole platform attempt.
		timer := time.NewTimer(500 * time.Millisecond)
		select {
		case traceLoc = <-traceCh:
		case <-timer.C:
		case <-ctx.Done():
		}
		timer.Stop()
	}
	cancelTrace()
	if err != nil {
		return Result{Status: StatusLocked, Reason: "web_region_blocked", Evidence: "Claude 登录页重定向至官方地区不可用页面"}, traceLoc
	}
	lowerBody := strings.ToLower(string(body))
	// 优先识别 cf-mitigated: challenge 响应头，避免“挑战页含地区字样”误判为锁区。
	if isCFChallengeResponse(hdr, lowerBody) {
		return Result{Status: StatusError, Reason: "challenge", Err: fmt.Errorf("Claude 返回验证页，无法确认网页可用性")}, traceLoc
	}
	if code == http.StatusTooManyRequests {
		return Result{Status: StatusError, Reason: "rate_limited", Err: fmt.Errorf("Claude 登录页 HTTP 429，无法确认可用性")}, traceLoc
	}

	u, parseErr := url.Parse(finalURL)
	trustedHost := parseErr == nil && strings.EqualFold(u.Scheme, "https") && strings.EqualFold(u.Hostname(), "claude.ai")
	officialRegionPage := parseErr == nil && isOfficialClaudeRegionBlockURL(u)
	if (code == http.StatusOK || code == http.StatusForbidden) && (officialRegionPage || (trustedHost &&
		(strings.Contains(strings.ToLower(u.Path), "unavailable") || strings.Contains(lowerBody, "app-unavailable-in-region") || strings.Contains(lowerBody, "unavailable in your region")))) {
		return Result{Status: StatusLocked, Reason: "web_region_blocked", Evidence: "Claude 登录页返回明确地区不可用提示"}, traceLoc
	}
	if code == http.StatusForbidden {
		return Result{Status: StatusError, Reason: "web_hard_blocked", Err: fmt.Errorf("Claude 登录页返回 403（非验证页），可能被硬封锁或拒绝访问")}, traceLoc
	}
	if code != http.StatusOK || !trustedHost {
		return Result{Status: StatusError, Reason: "http_error", Err: fmt.Errorf("Claude 登录页 HTTP %d 或目标不明，无法确认网页可用性", code)}, traceLoc
	}
	if traceLoc != "" && claudeBlockedCountries[traceLoc] {
		return Result{Status: StatusError, Reason: "static_region_inconclusive", Err: fmt.Errorf("Claude 边缘地区 %s 需进一步交叉核验", traceLoc)}, traceLoc
	}
	// HTTP 200、通用错误页或单独的“login”均不足以证明是 Claude 登录页。
	if !strings.Contains(lowerBody, "claude") ||
		!(strings.Contains(lowerBody, "sign in") || strings.Contains(lowerBody, "log in") || strings.Contains(lowerBody, "login") || strings.Contains(lowerBody, "__next_data__")) {
		if truncated {
			return Result{Status: StatusError, Reason: "truncated", Err: fmt.Errorf("Claude 登录页超过读取上限被截断，未找到页面标记")}, traceLoc
		}
		return Result{Status: StatusError, Reason: "invalid_response", Err: fmt.Errorf("Claude 登录页缺少可验证的页面标记")}, traceLoc
	}
	return Result{Status: StatusUnlocked, Evidence: "Claude 登录页含页面标记，未验证登录和对话"}, traceLoc
}
