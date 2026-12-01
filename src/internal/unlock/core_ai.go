package unlock

import (
	"context"
	"fmt"
	"net/http"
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

// Gemini 不运营地区（ISO-3，参考 subs-check-pro 最新规则：HKG/MAC 已开放）
var geminiBlockedAlpha3 = map[string]bool{
	"CHN": true, "RUS": true, "BLR": true,
	"CUB": true, "IRN": true, "PRK": true, "SYR": true,
}

var (
	reGeminiRegion = regexp.MustCompile(`\[1,null,null,\d+,\d+,\\?"([A-Z]{3})\\?"`)
	reGeminiEdHLke = regexp.MustCompile(`\[45700351,null,(true|false),null,null,null,\\?"edHLke\\?"\]`)
	reGeminiXgpeRd = regexp.MustCompile(`\[45631641,null,(true|false),null,null,null,\\?"XgpeRd\\?"\]`)
	reMetaAILocale = regexp.MustCompile(`"locale"\s*:\s*"[a-z]{2}_([A-Z]{2})"`)
)

func init() {
	Register(PlatformDef{
		ID:         "chatgpt_web",
		ColumnName: "ChatGPT网页",
		Category:   "AI",
		Detect:     detectChatGPTWeb,
	})
	Register(PlatformDef{
		ID:         "chatgpt_android",
		ColumnName: "ChatGPT安卓",
		Category:   "AI",
		Detect:     detectChatGPTAndroid,
	})
	Register(PlatformDef{
		ID:         "chatgpt_ios",
		ColumnName: "ChatGPT_iOS",
		Category:   "AI",
		Detect:     detectChatGPTIOS,
	})
	Register(PlatformDef{
		ID:         "gemini",
		ColumnName: "Gemini",
		Category:   "AI",
		Detect:     detectGemini,
	})
	Register(PlatformDef{
		ID:         "claude",
		ColumnName: "Claude",
		Category:   "AI",
		Detect:     detectClaude,
	})
	Register(PlatformDef{
		ID:         "copilot",
		ColumnName: "Copilot",
		Category:   "AI",
		Detect:     detectCopilot,
	})
	Register(PlatformDef{
		ID:         "meta_ai",
		ColumnName: "MetaAI",
		Category:   "AI",
		Detect:     detectMetaAI,
	})
}

// detectChatGPTWeb 检测 ChatGPT 网页端合规与区域可用性
func detectChatGPTWeb(ctx context.Context, env *SharedEnv) Result {
	cli := env.NewClient(10*time.Second, 5)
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
		// 合规接口无法确认时，再请求网页首页寻找明确的封锁标记（借鉴 MediaUnlockTest 的思路）：
		// 仅 "VPN/代理 + 拒绝类" 组合才认定网页端被封锁；挑战页与普通拒绝维持“无法确认”。
		if block := chatGPTWebBlockedEvidence(ctx, env); block != nil {
			return *block
		}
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
		return fmtErr(fmt.Errorf("ChatGPT 地区 %s 需进一步确认，静态名单不构成限制证据", region))
	}
	return Result{Status: StatusUnlocked, Region: region, Evidence: evidence, RegionSource: source}
}

// chatGPTWebBlockedEvidence 仅在合规接口无法确认时作为补充证据请求网页首页。
// 必须同时出现 VPN/代理相关词与拒绝/受限类词（如 "Access blocked ... VPN"）且 HTTP ≥ 400 才判定封锁；
// 页面普通出现 “vpn” 的文案、Cloudflare 挑战页、请求失败一律不构成证据（网络失败不是封锁）。
func chatGPTWebBlockedEvidence(ctx context.Context, env *SharedEnv) *Result {
	cli := env.NewClient(10*time.Second, 3)
	code, body, _, err := doRequestRead(
		ctx,
		cli,
		http.MethodGet,
		"https://chatgpt.com/",
		nil,
		nil,
		256*1024,
	)
	if err != nil {
		return nil
	}
	lower := strings.ToLower(string(body))
	vpn := strings.Contains(lower, "vpn") || strings.Contains(lower, "proxy")
	deny := strings.Contains(lower, "blocked") || strings.Contains(lower, "not available") ||
		strings.Contains(lower, "unavailable") || strings.Contains(lower, "unsupported") ||
		strings.Contains(lower, "denied") || strings.Contains(lower, "restricted")
	if vpn && deny && code >= http.StatusForbidden {
		return &Result{
			Status:       StatusLocked,
			Evidence:     "网页首页同时出现 VPN 与拒绝标记",
			RegionSource: "chatgpt_web_page",
		}
	}
	return nil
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
	cli := env.NewClient(10*time.Second, 5)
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
	cli := env.NewClient(10*time.Second, 5)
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

// detectGemini 检测 Google Gemini 可用性与三位地区码（含 /sorry/ 风控自动降级校准）
func detectGemini(ctx context.Context, env *SharedEnv) Result {
	var botDetected bool
	cli := &http.Client{
		Transport: env.BaseTransport,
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

	code, body, _, err := doRequestRead(ctx, cli, http.MethodGet, "https://gemini.google.com/", nil, nil, 1024*1024)
	if err != nil {
		return fmtErr(err)
	}

	if botDetected {
		return fmtErr(fmt.Errorf("Gemini 返回验证页，无法确认可用性"))
	}

	if code != http.StatusOK {
		return fmtErr(fmt.Errorf("Gemini HTTP %d，无法判断地区限制", code))
	}
	lowerBody := strings.ToLower(string(body))
	if strings.Contains(lowerBody, "cf_chl") || strings.Contains(lowerBody, "just a moment") {
		return fmtErr(fmt.Errorf("Gemini 返回验证页，无法确认可用性"))
	}

	m := reGeminiRegion.FindSubmatch(body)
	if len(m) > 1 {
		a3 := string(m[1])
		if !geminiBlockedAlpha3[a3] {
			return fmtUnlocked(a3)
		}
		// 即使在封锁表中，若两个完整功能开关均为 true，视为疑似已解封
		if matchSubTrue(reGeminiEdHLke, body) && matchSubTrue(reGeminiXgpeRd, body) {
			return Result{Status: StatusUnlocked, Region: a3, Note: "疑似"}
		}
		return fmtLocked()
	}

	// 兼容旧版特征串
	if strings.Contains(string(body), "45631641,null,true") {
		gCountry := env.GetGoogleCountry(ctx)
		if gCountry != "" {
			return fmtUnlocked(alpha2ToAlpha3(gCountry))
		}
		return fmtUnlocked("")
	}

	return fmtErr(fmt.Errorf("Gemini 页面缺少地区及可用性证据"))
}

func matchSubTrue(re *regexp.Regexp, body []byte) bool {
	m := re.FindSubmatch(body)
	return len(m) > 1 && string(m[1]) == "true"
}

// detectClaude 检测 Anthropic Claude 区域解锁情况
func detectClaude(ctx context.Context, env *SharedEnv) Result {
	cli := env.NewClient(10*time.Second, 5)
	loc := fetchCFTraceLoc(ctx, cli, "https://claude.ai/cdn-cgi/trace")
	code, body, finalURL, err := doRequestRead(ctx, cli, http.MethodGet, "https://claude.ai/login", nil, nil, 128*1024)
	if err != nil {
		return fmtErr(err)
	}
	lowerURL := strings.ToLower(finalURL)
	lowerBody := strings.ToLower(string(body))
	if strings.Contains(lowerURL, "unavailable") ||
		strings.Contains(lowerBody, "app-unavailable-in-region") ||
		strings.Contains(lowerBody, "unavailable in your region") {
		return fmtLocked()
	}
	if loc == "" {
		loc = env.LandingCountry
	}
	// 挑战页只能证明受到验证，不能推断已解锁或地区被封。
	if strings.Contains(lowerBody, "just a moment") || strings.Contains(lowerBody, "cf_chl") {
		return fmtErr(fmt.Errorf("Claude 返回验证页，无法确认可用性"))
	}
	if claudeBlockedCountries[loc] {
		return fmtErr(fmt.Errorf("Claude 地区 %s 需进一步确认，静态名单不构成限制证据", loc))
	}
	if code == http.StatusOK {
		return fmtUnlocked(loc)
	}
	return fmtErr(fmt.Errorf("Claude 接口 HTTP %d，无法确认可用性", code))
}

// detectCopilot 检测 Microsoft Copilot 主页与 API 可用性（复用 subs-check-pro 两步法）
func detectCopilot(ctx context.Context, env *SharedEnv) Result {
	cli := env.NewClient(10*time.Second, 5)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://copilot.microsoft.com/", nil)
	if err != nil {
		return fmtLocked()
	}
	req.Header.Set("User-Agent", defaultDesktopUA)

	resp, err := cli.Do(req)
	if err != nil {
		return fmtErr(err)
	}
	finalURL := ""
	if resp.Request != nil && resp.Request.URL != nil {
		finalURL = strings.ToLower(resp.Request.URL.String())
	}
	statusCode := resp.StatusCode
	_ = resp.Body.Close() // 立即关闭流节省流量

	if strings.Contains(finalURL, "cn.bing") ||
		strings.Contains(finalURL, "blocked") ||
		strings.Contains(finalURL, "sorry") {
		return fmtLocked()
	}

	if statusCode < 200 || statusCode >= 300 {
		return fmtErr(fmt.Errorf("Copilot HTTP %d，无法确认可用性", statusCode))
	}
	apiCode, _, _, apiErr := doRequestRead(ctx, cli, http.MethodGet, "https://copilot.microsoft.com/c/api/user", nil, nil, 16*1024)
	if apiErr != nil {
		return fmtErr(apiErr)
	}
	if apiCode == http.StatusOK || apiCode == http.StatusUnauthorized {
		return fmtUnlocked(env.LandingCountry)
	}
	return fmtErr(fmt.Errorf("Copilot API HTTP %d，无法确认可用性", apiCode))
}

// detectMetaAI 检测 Meta AI 区域可用性
func detectMetaAI(ctx context.Context, env *SharedEnv) Result {
	cli := env.NewClient(10*time.Second, 5)
	code, body, _, err := doRequestRead(ctx, cli, http.MethodGet, "https://www.meta.ai/", nil, nil, 256*1024)
	if err != nil {
		return fmtErr(err)
	}
	lower := strings.ToLower(string(body))
	// 挑战页既不能确认解锁，也不能确认锁区。
	if code == http.StatusForbidden && strings.Contains(lower, "executechallenge") {
		return Result{Status: StatusError, Err: fmt.Errorf("MetaAI 返回挑战页，无法确认可用性")}
	}
	if strings.Contains(lower, "not available in your country") ||
		strings.Contains(lower, "meta ai isn't available yet") ||
		strings.Contains(lower, "geo_blocked") {
		return fmtLocked()
	}
	if code < 200 || code >= 300 {
		return fmtErr(fmt.Errorf("MetaAI HTTP %d，无法确认可用性", code))
	}
	if m := reMetaAILocale.FindSubmatch(body); len(m) > 1 {
		return fmtUnlocked(string(m[1]))
	}
	if strings.Contains(lower, "meta ai") {
		return fmtUnlocked(env.LandingCountry)
	}
	return fmtErr(fmt.Errorf("MetaAI 页面缺少可用性证据"))
}
