package unlock

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"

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

// detectChatGPTWeb 检测 ChatGPT 网页端合规与区域可用性
func detectChatGPTWeb(ctx context.Context, env *SharedEnv) Result {
	cli := env.NewClient(5)
	code, body, _, err := doRequestRead(
		ctx,
		cli,
		http.MethodGet,
		"https://api.openai.com/compliance/cookie_requirements",
		nil,
		nil,
		64*1024,
	)
	if err != nil {
		return fmtErr(err)
	}

	lower := strings.ToLower(string(body))
	if strings.Contains(lower, "unsupported_country") {
		return fmtLocked()
	}
	// 403、验证页与通用拒绝不等于明确的地区封锁。
	if code == http.StatusForbidden || strings.Contains(lower, "request is not allowed") ||
		strings.Contains(lower, "cf_chl") || strings.Contains(lower, "just a moment") {
		return fmtErr(fmt.Errorf("ChatGPT 接口受限或遇到验证，无法确认地区可用性"))
	}

	if code < 200 || code >= 300 {
		return fmtErr(fmt.Errorf("ChatGPT 接口 HTTP %d，无法确认可用性", code))
	}

	var parsed struct {
		Country               string `json:"country"`
		CookieConsentRequired *bool  `json:"cookie_consent_required"`
	}
	if json.Unmarshal(body, &parsed) != nil {
		return fmtErr(fmt.Errorf("ChatGPT 合规响应无法解析"))
	}
	traceRegion := env.GetChatGPTTraceLoc(ctx)
	region := strings.ToUpper(parsed.Country)
	source := "openai_compliance"
	evidence := "合规接口返回国家信息"
	if !validOpenAIRegion(region) {
		if parsed.CookieConsentRequired == nil || !validOpenAIRegion(traceRegion) {
			return fmtErr(fmt.Errorf("ChatGPT 合规响应缺少有效国家信息或地区证据"))
		}
		region = traceRegion
		source = "chatgpt_trace"
		evidence = "合规接口返回 Cookie 配置，地区来自服务边缘"
	} else if validOpenAIRegion(traceRegion) && traceRegion != region {
		return fmtErr(fmt.Errorf("ChatGPT 地区证据不一致：合规接口 %s，服务边缘 %s", region, traceRegion))
	}
	if openAIBlockedCountries[region] {
		if source == "openai_compliance" {
			return Result{Status: StatusLocked, Region: region, Evidence: "合规接口国家在不受支持名单", RegionSource: source, Reason: "unsupported_region"}
		}
		return fmtErr(fmt.Errorf("ChatGPT 地区 %s 需进一步确认，静态名单不构成限制证据", region))
	}
	return Result{Status: StatusUnlocked, Region: region, Evidence: evidence, RegionSource: source}
}

func validOpenAIRegion(region string) bool {
	if len(region) != 2 {
		return false
	}
	region = strings.ToUpper(region)
	return region[0] >= 'A' && region[0] <= 'Z' && region[1] >= 'A' && region[1] <= 'Z'
}

// chatGPTMobileRestriction 仅识别明确限制标记；普通文本中的 vpn 不构成证据。
func chatGPTMobileRestriction(body []byte) bool {
	lower := strings.ToLower(string(body))
	return strings.Contains(lower, "unsupported_country") ||
		strings.Contains(lower, "disallowed_isp") ||
		strings.Contains(lower, "vpn_detected") ||
		strings.Contains(lower, "vpn is not allowed")
}

func chatGPTMobileEvidence(code int, body []byte) *Result {
	if chatGPTMobileRestriction(body) {
		r := fmtLocked()
		return &r
	}
	lower := strings.ToLower(string(body))
	if code == http.StatusForbidden || strings.Contains(lower, "cf_chl") || strings.Contains(lower, "just a moment") {
		r := fmtErr(fmt.Errorf("ChatGPT 接口受限或遇到验证，无法确认地区可用性"))
		return &r
	}
	if code < 200 || code >= 300 {
		r := fmtErr(fmt.Errorf("ChatGPT 接口 HTTP %d，无法确认可用性", code))
		return &r
	}
	var parsed struct {
		Status string `json:"status"`
		OK     *bool  `json:"ok"`
	}
	if json.Unmarshal(body, &parsed) != nil || (parsed.OK == nil && parsed.Status == "") {
		r := fmtErr(fmt.Errorf("ChatGPT 移动端响应缺少可用性证据"))
		return &r
	}
	status := strings.ToLower(strings.TrimSpace(parsed.Status))
	if (parsed.OK != nil && !*parsed.OK) || (status != "" && status != "ok" && status != "normal" && status != "healthy" && status != "operational") {
		r := fmtErr(fmt.Errorf("ChatGPT 移动端状态不明确"))
		return &r
	}
	return nil
}

// detectChatGPTAndroid 模拟官方 ChatGPT Android 客户端检测原生 App 可用性
func detectChatGPTAndroid(ctx context.Context, env *SharedEnv) Result {
	cli := env.NewClient(5)
	headers := map[string]string{
		"User-Agent":       "Mozilla/5.0 (Linux; Android 14; Pixel 8 Pro Build/UQ1A.240205.004) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36 ChatGPT/1.2024.317",
		"Accept":           "application/json",
		"Content-Type":     "application/json",
		"X-Requested-With": "com.openai.chatgpt",
		"Origin":           "https://chatgpt.com",
		"Referer":          "https://chatgpt.com/",
		"Sec-Ch-Ua-Mobile": "?1",
	}

	code, body, _, err := doRequestRead(
		ctx,
		cli,
		http.MethodGet,
		"https://android.chat.openai.com/public-api/mobile/server_status/v1",
		headers,
		nil,
		64*1024,
	)
	if err != nil {
		return fmtErr(err)
	}

	if result := chatGPTMobileEvidence(code, body); result != nil {
		return *result
	}

	region := env.GetChatGPTTraceLoc(ctx)
	if openAIBlockedCountries[region] {
		return fmtErr(fmt.Errorf("ChatGPT 地区 %s 需进一步确认，静态名单不构成限制证据", region))
	}
	source := ""
	if region != "" {
		source = "chatgpt_trace"
	}
	return Result{Status: StatusUnlocked, Region: region, Evidence: "移动端状态接口返回成功状态", RegionSource: source}
}

// detectChatGPTIOS 模拟官方 ChatGPT iOS 客户端检测原生 App 可用性（复用并增强 subs-check-pro 逻辑）
func detectChatGPTIOS(ctx context.Context, env *SharedEnv) Result {
	cli := env.NewClient(5)
	headers := map[string]string{
		"User-Agent":       "Mozilla/5.0 (iPhone; CPU iPhone OS 17_6_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148 ChatGPT/3.0",
		"Accept":           "application/json",
		"Content-Type":     "application/json",
		"X-Requested-With": "com.openai.chatgpt",
		"Referer":          "https://chat.openai.com/",
		"Origin":           "https://chat.openai.com",
		"Sec-Fetch-Site":   "same-origin",
		"Sec-Ch-Ua-Mobile": "?1",
	}

	code, body, _, err := doRequestRead(
		ctx,
		cli,
		http.MethodGet,
		"https://ios.chat.openai.com/public-api/mobile/server_status/v1",
		headers,
		nil,
		64*1024,
	)
	if err != nil {
		return fmtErr(err)
	}

	if result := chatGPTMobileEvidence(code, body); result != nil {
		return *result
	}

	region := env.GetChatGPTTraceLoc(ctx)
	if openAIBlockedCountries[region] {
		return fmtErr(fmt.Errorf("ChatGPT 地区 %s 需进一步确认，静态名单不构成限制证据", region))
	}
	source := ""
	if region != "" {
		source = "chatgpt_trace"
	}
	return Result{Status: StatusUnlocked, Region: region, Evidence: "移动端状态接口返回成功状态", RegionSource: source}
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
