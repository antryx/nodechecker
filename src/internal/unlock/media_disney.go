package unlock

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"html"
	"io"
	"math"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/andybalholm/brotli"
	"github.com/goccy/go-json"
)

// Disney+ 列口径（匿名只读；不登录、不提交账号/邮箱/密码，不记录短期设备令牌）：
//
// 证据链：
//   1) reg：POST disney.api.edge.bamgrid.com/graph/v1/device/graphql 的匿名 registerDevice（现行网页端
//      主路径，Hyseen / KOP-XIAO / loonkit / ipregion），读取精确路径 extensions.sdk.session 的
//      inSupportedLocation（*bool）与 location.countryCode，并要求同次响应实际签发匿名授权
//      （extensions.sdk.token.accessToken / data.registerDevice.token.accessToken / grant.assertion），
//      避免只有 {inSupportedLocation:true,countryCode:...} 的残缺或诱导 JSON 被判 √。
//   2) web：桌面浏览器 TLS + CookieJar GET www.disneyplus.com/，同平台 HTTPS（www/disneyplus.com、
//      preview.disneyplus.com，标准 443）手工 ≤4 跳；只读取首段 <lang>[-<Script>]-<CC> 市场路径、
//      Region: <CC> … CNBL: [12]、unavailable / preview 路径、去脚本可见的 Disney+ 地区不可用文案，
//      以及经验证前缀确为 disney&browser&… 的公开 clientApiKey（用于公开密钥轮换时重试一次）。
//      绝不读取 geoOverrides / cmsRegionsEnabled / 任意 "region" 或首个 "countryCode"。
//   3) pub（可选旁证）：reg 已签发 accessToken 且报告受支持时，只读 POST /v1/public/graphql 的
//      globalization.uiLanguage；成功加 +pub，普通失败不抹杀已成立的设备会话，但若返回结构化
//      forbidden-location / unreliable-location，则说明该出口令牌使用被明确拒绝。
//   4) dev → tok → gql（有界回退）：仅当 reg 未给出可用会话、未遇风控/限流/外跳/明确位置拒绝/冲突/
//      超时或取消时，走传统 REST /devices → /token（form）→ GraphQL refreshToken；reg 传输错或截断亦只
//      追加这一次回退，/devices 首步失败即停，以覆盖仅 device/graphql 路径被重置而 REST 可通的出口。
//
// 锁区与 IP 拒绝的区分：
//   - BAM 机房/VPN 拒绝在 2026-12 仍普遍存在（koenoe/tvseri.es 2026-12-01 实测 AWS/Azure 被 token 层
//     拒绝；lmc999 标为 IP Banned；slyguy.addons#1149/#1256 德国住宅网也出现过单客户端 /token 400
//     forbidden-location 而官网/App 正常）。因此：
//     · inSupportedLocation=false + 严格 ISO-2 countryCode → ×（region_blocked）；
//     · 结构化 unreliable-location，或在另一腿已证明市场受支持时令牌腿返回 forbidden-location
//       → ×（ip_blocked，明确出口/代理拒绝而非国家未开放）；
//     · 无受支持会话旁证时 BAM 结构化 forbidden-location（OAuth error_description 或 GraphQL
//       errors[].code / extensions.code）→ ×（forbidden_location：BAM 明确拒绝该位置/出口）；
//     · 同响应 errors 与 inSupportedLocation=true 并存，或单腿会话与网页强不可用互斥且无 pub 旁证
//       → -（region_conflict）；pub 已证实匿名只读接口可用而仅营销页误跳不可用时 → √(网页异常) CC。
//   - 普通 HTTP 401/403、CloudFront 通用 403（无国家封锁文案）、PerimeterX/Cloudflare/Akamai 验证、
//     429、invalid_client / 非位置的 unauthorized_client、bad-request / GraphQL 校验错误、外站或降级
//     跳转、超时/截断/网络错、缺有效国家或仅 /preview（无 BAM false 印证）均不作 ×，归对应 -。
//   - 不再保留历史脚本 region=="JP" 直接放行的特判，也不把非严格 ISO-2（UK/XX/AN/USA 等）输出到后缀。
//
// CSV 国家码：仅 StatusUnlocked 且 countryCode 通过 validISOAlpha2 时输出
// （disney_bam_session[+pub][+web]）；× / - 不附国家码。
// 边界：匿名设备会话与只读全球化查询可用 ≠ 账号登录、订阅/当地支付、具体片库或 DRM 实际起播。

const (
	disneyBAMBase       = "https://disney.api.edge.bamgrid.com"
	disneyWebBase       = "https://www.disneyplus.com/"
	disneyWebClientID   = "disney-svod-3d9324fc"
	maxDisneyAPIBody    = 96 * 1024
	maxDisneyWebBody    = 1024 * 1024 // #230 实测现行 www 首页多为 512–768 KiB，512 KiB 会截断页内公开配置
	disneyMaxWebHops    = 4
	disneyNoStatus      = math.MinInt
	disneyBrowserPubKey = "ZGlzbmV5JmJyb3dzZXImMS4wLjA.Cu56AgSfBTDag5NiRA81oLHkDZfu5L3CKadnefEAY84" // 公开匿名 disney&browser&1.0.0 键，非用户凭据
)

var (
	reDisneyTokenChars  = regexp.MustCompile(`^[A-Za-z0-9._~+/-]{16,1000}={0,2}$`) // RFC 6750 b64token；拒空白/CRLF/引号
	reDisneyKeyChars    = regexp.MustCompile(`^[A-Za-z0-9_-]{8,128}\.[A-Za-z0-9_-]{8,192}$`)
	reDisneyClientKeyRe = regexp.MustCompile(`(?s)"clientId"\s*:\s*"([^"\\]{1,120})"\s*,\s*"clientApiKey"\s*:\s*"([^"\\]{1,320})"`)
	reDisneyAnyAPIKeyRe = regexp.MustCompile(`"clientApiKey"\s*:\s*"([^"\\]{1,320})"`)
	reDisneyRegionMark  = regexp.MustCompile(`\bRegion:\s*([A-Za-z]{2})\b`)
	reDisneyCNBLMark    = regexp.MustCompile(`\bCNBL:\s*([12])\b`)
	reDisneyTitle       = regexp.MustCompile(`(?is)<title\b[^>]*>(.*?)</title\s*>`)
	reDisneyStripBlock  = regexp.MustCompile(`(?is)<script\b[^>]*>.*?</script\s*>|<style\b[^>]*>.*?</style\s*>|<noscript\b[^>]*>.*?</noscript\s*>|<!--.*?-->`)
	reDisneyTags        = regexp.MustCompile(`(?s)<[^>]+>`)
	reDisneyUnavailPath = regexp.MustCompile(`(?i)^(?:/[a-z]{2,3}(?:-[a-z]{2,4}){1,2})?/(unavailable|not-available|unsupported|why-not-available)(?:/|$)`)
	reDisneyPreviewPath = regexp.MustCompile(`(?i)^(?:/[a-z]{2,3}(?:-[a-z]{2,4}){1,2})?/(preview|coming-soon)(?:/|$)`)
	reDisneyLocaleSeg   = regexp.MustCompile(`^([A-Za-z]{2,3})(?:-([A-Za-z]{4}))?-([A-Za-z]{2})$`)
	reDisneyVisibleDeny = regexp.MustCompile(`(?i)\bdisney\+\s+(?:is\s+(?:currently\s+)?not|isn't|is\s+not\s+yet)\s+available\s+in\s+your\s+(?:region|country|location)\b`)
	reDisneyGenericDeny = regexp.MustCompile(`(?i)\bnot\s+available\s+in\s+your\s+(?:region|country|location)\b|\bunavailable\s+in\s+your\s+(?:region|country|location)\b`)
	reDisneyEmbedFalse  = regexp.MustCompile(`(?i)\\?"inSupportedLocation\\?"\s*:\s*false\b`)
	reDisneyOGIdentity  = regexp.MustCompile(`(?i)(?:property|name)=["'](?:og:site_name|og:url|twitter:title)["'][^>]*content=["'][^"']*disney|content=["'][^"']*disney[^"']*["'][^>]*(?:property|name)=["'](?:og:site_name|og:url|twitter:title)["']`)
	reDisneyCanonical   = regexp.MustCompile(`(?i)<link\b[^>]*rel=["']canonical["'][^>]*href=["']https://(?:www\.|preview\.)?disneyplus\.com/`)
)

type disneySummaryError struct {
	summary string
	cause   error
}

func (e *disneySummaryError) Error() string { return e.summary }
func (e *disneySummaryError) Unwrap() error { return e.cause }

func isDisneyTimeout(ctx context.Context, err error) bool {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func disneyNetCode(ctx context.Context, err error) string {
	if errors.Is(err, context.Canceled) && errors.Is(ctx.Err(), context.Canceled) {
		return "skip"
	}
	if isDisneyTimeout(ctx, err) {
		return "timeout"
	}
	return "neterr"
}

// ---- HTTP 有界读取与 WAF 识别 ----

type disneyHTTP struct {
	status    int
	body      []byte
	finalURL  *url.URL
	truncated bool
	bucket    string
	cfCountry bool // CloudFront 明确按国家封锁模板
	cfGeneric bool // CloudFront 通用 403（无国家文案）
	code      string
	err       error
}

func newDisneyClient(rt http.RoundTripper) *http.Client {
	cli := &http.Client{
		Transport: rt,
		Timeout:   0, // 与全仓一致：由外层 ctx / detectWithRetry 控制，不设内层硬超时
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	if jar, err := cookiejar.New(nil); err == nil {
		cli.Jar = jar
	}
	return cli
}

func disneyReadBody(resp *http.Response, maxBytes int) ([]byte, bool, error) {
	defer resp.Body.Close()
	var reader io.Reader = resp.Body
	switch strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Encoding"))) {
	case "gzip":
		gz, err := gzip.NewReader(resp.Body)
		if err != nil {
			return nil, false, err
		}
		defer gz.Close()
		reader = gz
	case "br":
		reader = brotli.NewReader(resp.Body)
	}
	buf := make([]byte, 0, min(maxBytes+1, 32*1024))
	chunk := make([]byte, 16*1024)
	for len(buf) <= maxBytes {
		want := min(len(chunk), maxBytes+1-len(buf))
		n, err := reader.Read(chunk[:want])
		if n > 0 {
			buf = append(buf, chunk[:n]...)
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				if len(buf) > maxBytes {
					return buf[:maxBytes], true, nil
				}
				return buf, false, nil
			}
			return buf[:min(len(buf), maxBytes)], false, err
		}
	}
	return buf[:maxBytes], true, nil
}

// disneyChallenge 区分真正的拦截/验证文档与正常页面内嵌的 PerimeterX / Akamai 传感器引用：
// 正常的 200 首页也会加载 _px / perimeterx / sec-cpt-if 脚本，弱标记仅在拒绝状态（403/429/503）
// 且伴随 captcha/blocked/denied 时成立；强标记在 2xx 还需是短验证壳或明确的挑战标题/组件。
func disneyChallenge(status int, lower string) bool {
	is2xx := status >= 200 && status < 300
	denyStatus := status == http.StatusForbidden || status == http.StatusTooManyRequests || status == http.StatusServiceUnavailable
	explicitChallengeDocument := strings.Contains(lower, "<title>just a moment") ||
		strings.Contains(lower, "verify you are human") ||
		strings.Contains(lower, "access to this page has been denied") ||
		strings.Contains(lower, "/captcha/challenge") || strings.Contains(lower, "captcha-challenge") ||
		strings.Contains(lower, "px-captcha")
	for _, tok := range []string{"px-captcha", "challenges.cloudflare.com", "cf_chl", "/captcha/challenge", "captcha-challenge"} {
		if strings.Contains(lower, tok) && (!is2xx || len(lower) < 64*1024 || explicitChallengeDocument) {
			return true
		}
	}
	for _, tok := range []string{"just a moment...", "<title>just a moment", "access to this page has been denied", "verify you are human"} {
		if strings.Contains(lower, tok) && (!is2xx || len(lower) < 64*1024) {
			return true
		}
	}
	if denyStatus {
		hasWeak := false
		for _, tok := range []string{"perimeterx", "_pxhd", "px-block", "sec-cpt-if", "bm-verify"} {
			if strings.Contains(lower, tok) {
				hasWeak = true
				break
			}
		}
		if hasWeak && (len(lower) < 16*1024 || strings.Contains(lower, "captcha") || strings.Contains(lower, "blocked") || strings.Contains(lower, "denied")) {
			return true
		}
	}
	return false
}

func disneyAPIHeaders(key, contentType, clientID, referer string, bearer bool) map[string]string {
	auth := key
	if bearer {
		auth = "Bearer " + key
	}
	if clientID == "" {
		clientID = disneyWebClientID
	}
	if referer == "" {
		referer = disneyWebBase
	}
	h := map[string]string{
		"User-Agent":           defaultDesktopUA,
		"Accept":               "application/json",
		"Accept-Language":      "en-US,en;q=0.9",
		"Accept-Encoding":      "gzip, br",
		"Content-Type":         contentType,
		"Authorization":        auth,
		"Origin":               "https://www.disneyplus.com",
		"Referer":              referer,
		"X-BAMSDK-Client-ID":   clientID,
		"X-BAMSDK-Platform":    "javascript/windows/chrome",
		"X-BAMSDK-Platform-ID": "browser",
		"X-DSS-Edge-Accept":    "vnd.dss.edge+json; version=2",
	}
	return h
}

func disneyWebHeaders(referer string) map[string]string {
	h := map[string]string{
		"User-Agent":                defaultDesktopUA,
		"Accept":                    "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
		"Accept-Language":           "en-US,en;q=0.9",
		"Accept-Encoding":           "gzip, br",
		"Sec-Fetch-Dest":            "document",
		"Sec-Fetch-Mode":            "navigate",
		"Sec-Fetch-Site":            "none",
		"Upgrade-Insecure-Requests": "1",
	}
	if referer != "" {
		h["Referer"] = referer
		h["Sec-Fetch-Site"] = "same-origin"
	}
	return h
}

// disneyDoOnce 单次请求（API 不自动跟随任何 3xx，避免把 Authorization 或表单带往跳转目标）。
func disneyDoOnce(ctx context.Context, cli *http.Client, method, target string, headers map[string]string, body io.Reader, maxBytes int) disneyHTTP {
	out := disneyHTTP{status: disneyNoStatus, code: "ok", bucket: "none"}
	req, err := http.NewRequestWithContext(ctx, method, target, body)
	if err != nil {
		out.code, out.err = "neterr", err
		return out
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := cli.Do(req)
	if err != nil {
		out.code, out.err = disneyNetCode(ctx, err), err
		return out
	}
	if resp.Request != nil && resp.Request.URL != nil {
		out.finalURL = resp.Request.URL
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4*1024))
		_ = resp.Body.Close()
		out.status, out.code = resp.StatusCode, "redirect"
		if loc := strings.TrimSpace(resp.Header.Get("Location")); loc != "" {
			if base, e1 := url.Parse(target); e1 == nil {
				if next, e2 := url.Parse(loc); e2 == nil {
					out.finalURL = base.ResolveReference(next)
				}
			}
		}
		return out
	}
	data, trunc, rerr := disneyReadBody(resp, maxBytes)
	out.status, out.body, out.truncated, out.bucket = resp.StatusCode, data, trunc, sizeBucket(len(data))
	lower := strings.ToLower(string(data))
	if resp.StatusCode == http.StatusForbidden && strings.Contains(lower, "403 error") && strings.Contains(lower, "cloudfront") {
		if strings.Contains(lower, "block access from your country") {
			out.cfCountry = true
		} else {
			out.cfGeneric = true
		}
	}
	if disneyChallenge(resp.StatusCode, lower) {
		out.code = "challenge"
		if rerr != nil {
			out.err = rerr
		}
		return out
	}
	if rerr != nil {
		out.code, out.err = disneyNetCode(ctx, rerr), rerr
		return out
	}
	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		out.code = "ok"
	case resp.StatusCode == http.StatusBadRequest:
		out.code = "bad_request"
	case resp.StatusCode == http.StatusUnauthorized:
		out.code = "unauthorized"
	case resp.StatusCode == http.StatusForbidden:
		if out.cfCountry {
			out.code = "cf_country_block"
		} else {
			out.code = "forbidden"
		}
	case resp.StatusCode == http.StatusNotFound:
		out.code = "not_found"
	case resp.StatusCode == http.StatusTooManyRequests:
		out.code = "rate_limited"
	case resp.StatusCode == http.StatusUnavailableForLegalReasons:
		out.code = "legal_451"
	default:
		out.code = "http_error"
	}
	return out
}

// ---- BAM JSON：结构化错误与精确 session ----

type disneySessionView struct {
	Supported    *bool
	Country      string
	CountryState string // ok / empty / nonstd / conflict
	HasErrors    bool
	ErrKind      string // none / loc_forbidden / loc_unreliable / rate / auth_client / bad_request / other
	AccessToken  string // 仅内存使用，绝不输出
	HasGrant     bool
	Present      bool
}

func normDisneyErrCode(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.ReplaceAll(s, "_", "-")
	s = strings.Join(strings.Fields(s), "-")
	return s
}

func classifyDisneyErrAtom(code, desc, msg string) string {
	c := normDisneyErrCode(code)
	d := normDisneyErrCode(desc)
	m := strings.ToLower(strings.TrimSpace(msg))
	mJoin := strings.Join(strings.Fields(m), " ")
	for _, v := range []string{c, d} {
		switch v {
		case "forbidden-location":
			return "loc_forbidden"
		case "unreliable-location":
			return "loc_unreliable"
		}
	}
	if mJoin == "forbidden location" || m == "forbidden-location" {
		return "loc_forbidden"
	}
	if mJoin == "unreliable location" || m == "unreliable-location" {
		return "loc_unreliable"
	}
	for _, v := range []string{c, d} {
		switch v {
		case "rate-limited", "rate-limit", "too-many-requests", "throttled", "throttling", "temporarily-unavailable":
			return "rate"
		}
	}
	if c == "unauthorized-client" || c == "invalid-client" || c == "not-authorized" || c == "invalid-token" || c == "unauthorized" || c == "bad-credentials" {
		// unauthorized_client 只有带 forbidden/unreliable-location 描述才是位置拒绝（已在上方处理）。
		return "auth_client"
	}
	if c == "bad-request" || c == "invalid-request" || c == "invalid-grant" || c == "unsupported-grant-type" ||
		c == "validation-error" || c == "graphql-parse-failed" || c == "graphql-validation-failed" || strings.HasPrefix(c, "invalid-") {
		return "bad_request"
	}
	// 到这里说明既不是位置拒绝、限流，也不是可归类的鉴权/请求错误；
	// 空值与未知值都落到 other（rank 1），由上层用 worseDisneyErr 取最严重者。
	return "other"
}

func worseDisneyErr(a, b string) string {
	rank := map[string]int{"": 0, "none": 0, "other": 1, "bad_request": 2, "auth_client": 3, "rate": 4, "loc_forbidden": 5, "loc_unreliable": 6}
	if rank[b] > rank[a] {
		return b
	}
	if a == "" {
		return "none"
	}
	return a
}

func validDisneyOpaqueToken(s string) bool {
	return reDisneyTokenChars.MatchString(strings.TrimSpace(s))
}

func validDisneyBrowserKey(s string) bool {
	s = strings.TrimSpace(s)
	if !reDisneyKeyChars.MatchString(s) {
		return false
	}
	head, _, _ := strings.Cut(s, ".")
	for _, enc := range []*base64.Encoding{base64.RawURLEncoding, base64.URLEncoding, base64.RawStdEncoding, base64.StdEncoding} {
		if raw, err := enc.DecodeString(head); err == nil && strings.HasPrefix(string(raw), "disney&browser&") {
			return true
		}
	}
	return false
}

func disneyCountryState(raw string) (string, string) {
	cc := strings.ToUpper(strings.TrimSpace(raw))
	if cc == "" {
		return "", "empty"
	}
	if validISOAlpha2(cc) {
		return cc, "ok"
	}
	return "", "nonstd"
}

func parseDisneySessionJSON(body []byte, priorMinted bool) (disneySessionView, bool) {
	v := disneySessionView{CountryState: "empty", ErrKind: "none"}
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		return v, false
	}
	var root struct {
		Error            string `json:"error"`
		ErrorDescription string `json:"error_description"`
		Code             string `json:"code"`
		Description      string `json:"description"`
		Message          string `json:"message"`
		Errors           []struct {
			Code       string `json:"code"`
			Message    string `json:"message"`
			ErrorType  string `json:"errorType"`
			Extensions *struct {
				Code        string `json:"code"`
				Description string `json:"description"`
			} `json:"extensions"`
		} `json:"errors"`
		Data struct {
			RegisterDevice *struct {
				Grant *struct {
					Assertion string `json:"assertion"`
				} `json:"grant"`
				Token *struct {
					AccessToken string `json:"accessToken"`
				} `json:"token"`
				Session *struct {
					InSupportedLocation *bool  `json:"inSupportedLocation"`
					CountryCode         string `json:"countryCode"`
					Location            *struct {
						CountryCode string `json:"countryCode"`
					} `json:"location"`
				} `json:"session"`
			} `json:"registerDevice"`
			RefreshToken *struct {
				ActiveSession *struct {
					InSupportedLocation *bool `json:"inSupportedLocation"`
					Location            *struct {
						CountryCode string `json:"countryCode"`
					} `json:"location"`
				} `json:"activeSession"`
			} `json:"refreshToken"`
		} `json:"data"`
		Extensions struct {
			SDK struct {
				CountryCode string `json:"countryCode"`
				Session     *struct {
					InSupportedLocation *bool `json:"inSupportedLocation"`
					Location            *struct {
						CountryCode string `json:"countryCode"`
					} `json:"location"`
				} `json:"session"`
				Token *struct {
					AccessToken string `json:"accessToken"`
				} `json:"token"`
			} `json:"sdk"`
		} `json:"extensions"`
	}
	if json.Unmarshal(trimmed, &root) != nil {
		return v, false
	}
	if root.Error != "" || root.ErrorDescription != "" {
		v.HasErrors = true
		v.ErrKind = worseDisneyErr(v.ErrKind, classifyDisneyErrAtom(root.Error, root.ErrorDescription, root.Message))
	} else if root.Code != "" && root.Description != "" && root.Data.RegisterDevice == nil && root.Extensions.SDK.Session == nil {
		v.HasErrors = true
		v.ErrKind = worseDisneyErr(v.ErrKind, classifyDisneyErrAtom(root.Code, root.Description, root.Message))
	}
	for _, e := range root.Errors {
		v.HasErrors = true
		code, desc := e.Code, ""
		if e.Extensions != nil {
			if e.Extensions.Code != "" {
				code = e.Extensions.Code
			}
			desc = e.Extensions.Description
		}
		if code == "" {
			code = e.ErrorType
		}
		v.ErrKind = worseDisneyErr(v.ErrKind, classifyDisneyErrAtom(code, desc, e.Message))
	}
	if v.HasErrors && v.ErrKind == "" {
		v.ErrKind = "other"
	}

	type cand struct {
		sup      *bool
		cc       string
		conflict bool
	}
	var cands []cand
	if s := root.Extensions.SDK.Session; s != nil {
		raw := ""
		if s.Location != nil {
			raw = s.Location.CountryCode
		}
		topCC := strings.TrimSpace(root.Extensions.SDK.CountryCode)
		bad := false
		if topCC != "" {
			if strings.TrimSpace(raw) != "" && !strings.EqualFold(strings.TrimSpace(raw), topCC) {
				bad = true
			} else {
				raw = topCC
			}
		}
		cands = append(cands, cand{sup: s.InSupportedLocation, cc: raw, conflict: bad})
	}
	if rd := root.Data.RegisterDevice; rd != nil {
		if rd.Grant != nil && validDisneyOpaqueToken(rd.Grant.Assertion) {
			v.HasGrant = true
		}
		if rd.Token != nil && validDisneyOpaqueToken(rd.Token.AccessToken) {
			v.AccessToken = strings.TrimSpace(rd.Token.AccessToken)
		}
		if s := rd.Session; s != nil {
			raw := s.CountryCode
			bad := false
			if s.Location != nil && strings.TrimSpace(s.Location.CountryCode) != "" {
				if raw != "" && !strings.EqualFold(strings.TrimSpace(raw), strings.TrimSpace(s.Location.CountryCode)) {
					bad = true
				} else {
					raw = s.Location.CountryCode
				}
			}
			cands = append(cands, cand{sup: s.InSupportedLocation, cc: raw, conflict: bad})
		}
	}
	if rt := root.Data.RefreshToken; rt != nil && rt.ActiveSession != nil {
		raw := ""
		if rt.ActiveSession.Location != nil {
			raw = rt.ActiveSession.Location.CountryCode
		}
		cands = append(cands, cand{sup: rt.ActiveSession.InSupportedLocation, cc: raw})
	}
	if tok := root.Extensions.SDK.Token; tok != nil && validDisneyOpaqueToken(tok.AccessToken) {
		v.AccessToken = strings.TrimSpace(tok.AccessToken)
	}
	if priorMinted {
		v.HasGrant = true
	}
	for _, c := range cands {
		if c.sup == nil {
			continue
		}
		cc, st := disneyCountryState(c.cc)
		if c.conflict {
			st = "conflict"
		}
		if !v.Present {
			v.Present = true
			v.Supported = c.sup
			v.Country, v.CountryState = cc, st
			continue
		}
		if *v.Supported != *c.sup {
			v.CountryState = "conflict"
		}
		if st == "conflict" {
			v.Country, v.CountryState = "", "conflict"
		} else if st == "ok" {
			if v.CountryState == "ok" && v.Country != cc {
				v.CountryState = "conflict"
			} else if v.CountryState == "empty" || v.CountryState == "nonstd" {
				// A malformed placeholder is not a country conflict. Replace it
				// when the same session later provides a valid ISO country.
				v.Country, v.CountryState = cc, st
			}
		} else if st == "nonstd" && v.CountryState == "empty" {
			v.CountryState = "nonstd"
		}
	}
	return v, true
}

// ---- 各探针 ----

type disneyAPIProbe struct {
	attempted bool
	code      string // session_ok / unsupported / loc_forbidden / loc_unreliable / pub_denied / challenge / rate_limited / client_auth / bad_request / forbidden / cf_country / http_error / redirect / invalid_json / truncated / no_session / no_grant / no_region / nonstd_region / conflict / neterr / timeout / skip / none
	httpCode  int
	sup       string // t / f / -
	cc        string
	ccState   string // ok / empty / nonstd / conflict / -
	minted    string // acc / grant / prior / -
	errKind   string
	keySrc    string // builtin / page / -
	accessTok string // 仅内存使用
	bucket    string
	err       error
}

func emptyDisneyAPI(code string) disneyAPIProbe {
	return disneyAPIProbe{code: code, httpCode: disneyNoStatus, sup: "-", ccState: "-", minted: "-", errKind: "none", keySrc: "-", bucket: "none"}
}

func (p disneyAPIProbe) diagToken(name string) string {
	code := orNone(p.code)
	hc := "-"
	if p.httpCode != disneyNoStatus {
		hc = strconv.Itoa(p.httpCode)
	}
	cc := orDash(p.cc)
	if p.ccState != "ok" && p.ccState != "" && p.ccState != "-" {
		cc = orNone(p.ccState)
	}
	ek := p.errKind
	switch ek {
	case "none", "loc_forbidden", "loc_unreliable", "rate", "auth_client", "bad_request", "other":
	default:
		ek = "other"
	}
	return fmt.Sprintf("%s:%s.h%s.s%s.%s.m%s.e%s.k%s.%s",
		name, code, hc, orNone(p.sup), cc, orNone(p.minted), orNone(ek), orNone(p.keySrc), orNone(p.bucket))
}

func classifyDisneyAPIFromHTTP(res disneyHTTP, v disneySessionView, parsed bool, priorMinted bool, keySrc string) disneyAPIProbe {
	p := emptyDisneyAPI("none")
	p.attempted = true
	p.httpCode, p.bucket, p.err, p.keySrc = res.status, res.bucket, res.err, keySrc
	p.cc, p.ccState = v.Country, v.CountryState
	if v.Supported != nil {
		if *v.Supported {
			p.sup = "t"
		} else {
			p.sup = "f"
		}
	}
	p.errKind = orNone(v.ErrKind)
	if v.AccessToken != "" {
		p.accessTok = v.AccessToken
		p.minted = "acc"
	} else if v.HasGrant {
		p.minted = "grant"
		if priorMinted {
			p.minted = "prior"
		}
	}
	if res.cfCountry || res.code == "cf_country_block" {
		p.code = "cf_country"
		return p
	}
	// 完整、无错误的成功会话 JSON 可能在无关字段中含挑战标记；
	// 仅在确有受支持地区和授权时忽略该文本标记，拒绝状态和错误响应仍保留验证判定。
	if res.code == "challenge" && res.status >= 200 && res.status < 300 && !res.truncated && res.err == nil &&
		parsed && !v.HasErrors && v.Supported != nil && *v.Supported && v.CountryState == "ok" && (v.HasGrant || v.AccessToken != "") {
		res.code = "ok"
	}
	if isLoc := v.ErrKind == "loc_forbidden" || v.ErrKind == "loc_unreliable"; isLoc && (res.status >= 200 && res.status < 500) && res.code != "rate_limited" && res.code != "challenge" {
		p.code = v.ErrKind
		// 同一响应同时给 errors 与 inSupportedLocation=true：保持互斥冲突，不直接判解锁或锁区。
		if v.Supported != nil && *v.Supported {
			p.code = "conflict"
		}
		return p
	}
	switch res.code {
	case "challenge", "neterr", "timeout", "skip":
		p.code = res.code
		return p
	case "rate_limited":
		p.code = "rate_limited"
		return p
	case "redirect":
		p.code = "redirect"
		return p
	}
	if res.truncated && (!parsed || res.code == "ok") {
		p.code = "truncated"
		if p.err == nil {
			p.err = io.ErrUnexpectedEOF
		}
		return p
	}
	if v.ErrKind == "rate" {
		p.code = "rate_limited"
		return p
	}
	if res.code == "unauthorized" || v.ErrKind == "auth_client" {
		p.code = "client_auth"
		return p
	}
	if res.code == "forbidden" {
		p.code = "forbidden"
		return p
	}
	if res.code == "legal_451" && !parsed {
		// 451 无结构化地区证据时按异常 HTTP，不单独当国家锁。
		p.code = "http_error"
		return p
	}
	//errors与受支持地区同时出现时，二者不能被业务错误直接掩盖。
	// rate/challenge 等较早分支已优先保留，这里只处理其余响应。
	if v.HasErrors && v.Supported != nil && *v.Supported {
		p.code = "conflict"
		return p
	}
	if res.code != "ok" {
		if v.ErrKind == "bad_request" || res.code == "bad_request" {
			p.code = "bad_request"
		} else if v.HasErrors {
			p.code = "bad_request"
		} else {
			p.code = "http_error"
		}
		return p
	}
	// HTTP 2xx
	if !parsed {
		p.code = "invalid_json"
		return p
	}
	if v.HasErrors {
		p.code = "bad_request"
		return p
	}
	if v.CountryState == "conflict" {
		p.code = "conflict"
		return p
	}
	if v.Supported == nil {
		p.code = "no_session"
		return p
	}
	if !*v.Supported {
		p.code = "unsupported"
		return p
	}
	if p.minted == "-" {
		p.code = "no_grant"
		return p
	}
	switch v.CountryState {
	case "ok":
		p.code = "session_ok"
	case "nonstd":
		p.code = "nonstd_region"
	default:
		p.code = "no_region"
	}
	return p
}

func disneyRegisterPayload() []byte {
	b, _ := json.Marshal(map[string]any{
		"operationName": "registerDevice",
		"query":         "mutation registerDevice($input: RegisterDeviceInput!) { registerDevice(registerDevice: $input) { grant { grantType assertion } token { accessToken accessTokenType } } }",
		"variables": map[string]any{
			"input": map[string]any{
				"applicationRuntime": "chrome",
				"deviceFamily":       "browser",
				"deviceLanguage":     "en",
				"deviceProfile":      "windows",
				"attributes": map[string]any{
					"browserName":            "chrome",
					"browserVersion":         chromeVersion,
					"manufacturer":           "microsoft",
					"model":                  nil,
					"operatingSystem":        "windows",
					"operatingSystemVersion": "10.0",
					"osDeviceIds":            []string{},
				},
			},
		},
	})
	return b
}

func probeDisneyRegister(ctx context.Context, cli *http.Client, key, keySrc, clientID string) disneyAPIProbe {
	hdr := disneyAPIHeaders(key, "application/json", clientID, disneyWebBase, false)
	res := disneyDoOnce(ctx, cli, http.MethodPost, disneyBAMBase+"/graph/v1/device/graphql", hdr, bytes.NewReader(disneyRegisterPayload()), maxDisneyAPIBody)
	v, parsed := parseDisneySessionJSON(res.body, false)
	return classifyDisneyAPIFromHTTP(res, v, parsed, false, keySrc)
}

func probeDisneyPublic(ctx context.Context, cli *http.Client, accessToken string) disneyAPIProbe {
	p := emptyDisneyAPI("skip")
	if !validDisneyOpaqueToken(accessToken) {
		return p
	}
	body, _ := json.Marshal(map[string]any{
		"query":     "query($preferredLanguages: [String!]!, $version: String) { globalization(version: $version) { uiLanguage(preferredLanguages: $preferredLanguages) } }",
		"variables": map[string]any{"version": "1.5.0", "preferredLanguages": []string{"en"}},
	})
	hdr := disneyAPIHeaders(strings.TrimSpace(accessToken), "application/json", disneyWebClientID, disneyWebBase, true)
	res := disneyDoOnce(ctx, cli, http.MethodPost, disneyBAMBase+"/v1/public/graphql", hdr, bytes.NewReader(body), maxDisneyAPIBody)
	p.attempted = true
	p.httpCode, p.bucket, p.err = res.status, res.bucket, res.err
	if res.cfCountry {
		p.code = "cf_country"
		return p
	}
	trimmed := bytes.TrimSpace(res.body)
	if len(trimmed) > 0 && trimmed[0] == '{' {
		var g struct {
			Error            string `json:"error"`
			ErrorDescription string `json:"error_description"`
			Code             string `json:"code"`
			Description      string `json:"description"`
			Message          string `json:"message"`
			Errors           []struct {
				Code       string `json:"code"`
				Message    string `json:"message"`
				Extensions *struct {
					Code string `json:"code"`
				} `json:"extensions"`
			} `json:"errors"`
			Data *struct {
				Globalization *struct {
					UILanguage string `json:"uiLanguage"`
				} `json:"globalization"`
			} `json:"data"`
		}
		if json.Unmarshal(trimmed, &g) == nil {
			ek := "none"
			if g.Error != "" || g.ErrorDescription != "" {
				ek = worseDisneyErr(ek, classifyDisneyErrAtom(g.Error, g.ErrorDescription, g.Message))
			} else if g.Code != "" && g.Description != "" && g.Data == nil {
				ek = worseDisneyErr(ek, classifyDisneyErrAtom(g.Code, g.Description, g.Message))
			}
			for _, e := range g.Errors {
				c := e.Code
				if e.Extensions != nil && e.Extensions.Code != "" {
					c = e.Extensions.Code
				}
				ek = worseDisneyErr(ek, classifyDisneyErrAtom(c, "", e.Message))
			}
			p.errKind = ek
			if (ek == "loc_forbidden" || ek == "loc_unreliable") && res.status >= 200 && res.status < 500 && res.code != "rate_limited" && res.code != "challenge" {
				p.code = ek
				return p
			}
			if res.code == "ok" && res.truncated {
				p.code = "truncated"
				p.err = io.ErrUnexpectedEOF
				return p
			}
			if res.code == "ok" {
				if len(g.Errors) > 0 || ek != "none" {
					if ek == "rate" {
						p.code = "rate_limited"
					} else if ek == "auth_client" {
						p.code = "client_auth"
					} else {
						p.code = "bad_request"
					}
					return p
				}
				if g.Data != nil && g.Data.Globalization != nil && strings.TrimSpace(g.Data.Globalization.UILanguage) != "" {
					p.code = "pub_ok"
					return p
				}
				p.code = "no_session"
				return p
			}
			if ek == "rate" {
				p.code = "rate_limited"
				return p
			}
			if ek == "auth_client" {
				p.code = "client_auth"
				return p
			}
		} else if res.code == "ok" {
			p.code = "invalid_json"
			if res.truncated {
				p.code = "truncated"
				p.err = io.ErrUnexpectedEOF
			}
			return p
		}
	} else if res.code == "ok" {
		p.code = "invalid_json"
		return p
	}
	switch res.code {
	case "challenge", "rate_limited", "neterr", "timeout", "skip":
		p.code = res.code
	case "redirect":
		p.code = "redirect"
	case "unauthorized":
		p.code = "client_auth"
	case "forbidden":
		p.code = "forbidden"
	case "bad_request":
		p.code = "bad_request"
	default:
		p.code = "http_error"
	}
	return p
}

// 传统三步回退：/devices → /token → GraphQL refreshToken。
func probeDisneyLegacy(ctx context.Context, cli *http.Client, key, keySrc, clientID string) (dev, tok, gql disneyAPIProbe) {
	dev, tok, gql = emptyDisneyAPI("skip"), emptyDisneyAPI("skip"), emptyDisneyAPI("skip")
	dev.keySrc, tok.keySrc, gql.keySrc = keySrc, keySrc, keySrc

	dres := disneyDoOnce(ctx, cli, http.MethodPost, disneyBAMBase+"/devices",
		disneyAPIHeaders(key, "application/json; charset=UTF-8", clientID, disneyWebBase, true),
		strings.NewReader(`{"deviceFamily":"browser","applicationRuntime":"chrome","deviceProfile":"windows","attributes":{}}`), maxDisneyAPIBody)
	dev = classifyDisneyAPIFromHTTP(dres, disneySessionView{CountryState: "empty", ErrKind: "none"}, false, false, keySrc)
	if dres.cfCountry || dres.code == "cf_country_block" {
		dev.code = "cf_country"
		return
	}
	trimD := bytes.TrimSpace(dres.body)
	if len(trimD) > 0 && trimD[0] == '{' {
		var dj struct {
			Assertion        string `json:"assertion"`
			Error            string `json:"error"`
			ErrorDescription string `json:"error_description"`
			Errors           []struct {
				Code       string `json:"code"`
				Message    string `json:"message"`
				Extensions *struct {
					Code string `json:"code"`
				} `json:"extensions"`
			} `json:"errors"`
		}
		if json.Unmarshal(trimD, &dj) == nil {
			ek := "none"
			if dj.Error != "" || dj.ErrorDescription != "" {
				ek = worseDisneyErr(ek, classifyDisneyErrAtom(dj.Error, dj.ErrorDescription, ""))
			}
			for _, e := range dj.Errors {
				c := e.Code
				if e.Extensions != nil && e.Extensions.Code != "" {
					c = e.Extensions.Code
				}
				ek = worseDisneyErr(ek, classifyDisneyErrAtom(c, "", e.Message))
			}
			dev.errKind = ek
			if (ek == "loc_forbidden" || ek == "loc_unreliable") && dres.status >= 200 && dres.status < 500 && dres.code != "rate_limited" && dres.code != "challenge" {
				dev.code = ek
				return
			}
			if dres.code == "ok" && !dres.truncated && validDisneyOpaqueToken(dj.Assertion) {
				dev.code, dev.minted = "grant_ok", "grant"
				form := url.Values{
					"grant_type":         {"urn:ietf:params:oauth:grant-type:token-exchange"},
					"latitude":           {"0"},
					"longitude":          {"0"},
					"platform":           {"browser"},
					"subject_token":      {strings.TrimSpace(dj.Assertion)},
					"subject_token_type": {"urn:bamtech:params:oauth:token-type:device"},
				}
				tres := disneyDoOnce(ctx, cli, http.MethodPost, disneyBAMBase+"/token",
					disneyAPIHeaders(key, "application/x-www-form-urlencoded", clientID, disneyWebBase, true),
					strings.NewReader(form.Encode()), maxDisneyAPIBody)
				tok = parseDisneyTokenExchange(tres, keySrc)
				if tok.code != "token_ok" || ctx.Err() != nil {
					return
				}
				payload, _ := json.Marshal(map[string]any{
					"operationName": "refreshToken",
					"query":         "mutation refreshToken($input: RefreshTokenInput!) { refreshToken(refreshToken: $input) { activeSession { sessionId inSupportedLocation location { countryCode } } } }",
					"variables":     map[string]any{"input": map[string]string{"refreshToken": tok.accessTok}},
				})
				gres := disneyDoOnce(ctx, cli, http.MethodPost, disneyBAMBase+"/graph/v1/device/graphql",
					disneyAPIHeaders(key, "application/json", clientID, disneyWebBase, false),
					bytes.NewReader(payload), maxDisneyAPIBody)
				v, parsed := parseDisneySessionJSON(gres.body, true)
				gql = classifyDisneyAPIFromHTTP(gres, v, parsed, true, keySrc)
				return
			}
			if dres.code == "ok" && dres.truncated {
				dev.code, dev.err = "truncated", io.ErrUnexpectedEOF
				return
			}
			if dres.code == "ok" && ek == "none" {
				dev.code = "no_grant"
				return
			}
			if dres.code == "ok" && ek != "none" {
				dev.code = "bad_request"
				if ek == "auth_client" {
					dev.code = "client_auth"
				} else if ek == "rate" {
					dev.code = "rate_limited"
				}
				return
			}
		} else if dres.code == "ok" {
			dev.code = "invalid_json"
			if dres.truncated {
				dev.code, dev.err = "truncated", io.ErrUnexpectedEOF
			}
			return
		}
	} else if dres.code == "ok" {
		dev.code = "invalid_json"
		if dres.truncated {
			dev.code, dev.err = "truncated", io.ErrUnexpectedEOF
		}
		return
	}
	if ek := dev.errKind; ek == "auth_client" {
		dev.code = "client_auth"
	} else if ek == "rate" {
		dev.code = "rate_limited"
	}
	return
}

func parseDisneyTokenExchange(res disneyHTTP, keySrc string) disneyAPIProbe {
	p := emptyDisneyAPI("none")
	p.attempted, p.httpCode, p.bucket, p.err, p.keySrc = true, res.status, res.bucket, res.err, keySrc
	if res.cfCountry {
		p.code = "cf_country"
		return p
	}
	trimmed := bytes.TrimSpace(res.body)
	if len(trimmed) > 0 && trimmed[0] == '{' {
		var tj struct {
			RefreshToken     string `json:"refresh_token"`
			AccessToken      string `json:"access_token"`
			Error            string `json:"error"`
			ErrorDescription string `json:"error_description"`
			Errors           []struct {
				Code       string `json:"code"`
				Message    string `json:"message"`
				Extensions *struct {
					Code string `json:"code"`
				} `json:"extensions"`
			} `json:"errors"`
		}
		if json.Unmarshal(trimmed, &tj) == nil {
			ek := "none"
			if tj.Error != "" || tj.ErrorDescription != "" {
				ek = worseDisneyErr(ek, classifyDisneyErrAtom(tj.Error, tj.ErrorDescription, ""))
			}
			for _, e := range tj.Errors {
				c := e.Code
				if e.Extensions != nil && e.Extensions.Code != "" {
					c = e.Extensions.Code
				}
				ek = worseDisneyErr(ek, classifyDisneyErrAtom(c, "", e.Message))
			}
			p.errKind = ek
			if (ek == "loc_forbidden" || ek == "loc_unreliable") && res.status >= 200 && res.status < 500 && res.code != "rate_limited" && res.code != "challenge" {
				p.code = ek
				return p
			}
			if res.code == "ok" {
				if res.truncated {
					p.code, p.err = "truncated", io.ErrUnexpectedEOF
					return p
				}
				if validDisneyOpaqueToken(tj.RefreshToken) {
					p.code, p.minted, p.accessTok = "token_ok", "prior", strings.TrimSpace(tj.RefreshToken)
					return p
				}
				if validDisneyOpaqueToken(tj.AccessToken) {
					p.code, p.minted, p.accessTok = "token_ok", "acc", strings.TrimSpace(tj.AccessToken)
					return p
				}
				if ek == "rate" {
					p.code = "rate_limited"
				} else if ek == "auth_client" {
					p.code = "client_auth"
				} else {
					p.code = "no_grant"
				}
				return p
			}
			switch {
			case ek == "rate" || res.code == "rate_limited":
				p.code = "rate_limited"
			case ek == "auth_client" || res.code == "unauthorized":
				p.code = "client_auth"
			case res.code == "challenge", res.code == "neterr", res.code == "timeout", res.code == "skip":
				p.code = res.code
			case res.code == "forbidden":
				p.code = "forbidden"
			case res.status >= 500:
				// A server failure cannot turn a body error into a definitive
				// client/location response. Keep it retryable as an HTTP error.
				p.code = "http_error"
			default:
				p.code = "bad_request"
			}
			return p
		}
		if res.code == "ok" {
			p.code = "invalid_json"
			if res.truncated {
				p.code, p.err = "truncated", io.ErrUnexpectedEOF
			}
			return p
		}
	} else if res.code == "ok" {
		p.code = "invalid_json"
		if res.truncated {
			p.code, p.err = "truncated", io.ErrUnexpectedEOF
		}
		return p
	}
	switch res.code {
	case "challenge", "rate_limited", "neterr", "timeout", "skip":
		p.code = res.code
	case "redirect":
		p.code = "redirect"
	case "unauthorized":
		p.code = "client_auth"
	case "forbidden":
		p.code = "forbidden"
	default:
		p.code = "http_error"
	}
	return p
}

// ---- www.disneyplus.com 首页 ----

type disneyWebProbe struct {
	code        string // ok / challenge / rate_limited / forbidden / cf_country / http_error / foreign_redirect / loop / neterr / timeout / skip / none
	httpCode    int
	hops        int
	identity    bool
	unavailPath bool
	previewPath bool
	visibleDeny bool
	embedFalse  bool
	localeCC    string
	regionCC    string
	cnbl        string // 1 / 2 / -
	keySrc      string // none / page_same / page_new
	pageKey     string // 仅内存使用
	clientID    string // 仅内存使用
	bucket      string
	err         error
}

func emptyDisneyWeb(code string) disneyWebProbe {
	return disneyWebProbe{code: code, httpCode: disneyNoStatus, cnbl: "-", keySrc: "none", bucket: "none"}
}

func (p disneyWebProbe) cc() string {
	if p.regionCC != "" {
		return p.regionCC
	}
	return p.localeCC
}

func (p disneyWebProbe) strongUnavailable() bool {
	return p.code == "ok" && p.identity && (p.unavailPath || p.visibleDeny)
}

func (p disneyWebProbe) corroboratedUnavailable() bool {
	if p.code == "cf_country" {
		return true
	}
	if p.code != "ok" || !p.identity || !p.visibleDeny {
		return false
	}
	return p.unavailPath || p.embedFalse
}

func (p disneyWebProbe) supportedMarketHint() bool {
	return p.code == "ok" && p.identity && !p.strongUnavailable() && !p.previewPath && !p.embedFalse && p.cc() != "" && p.cnbl != "2"
}

func (p disneyWebProbe) diagToken() string {
	id := 0
	if p.identity {
		id = 1
	}
	u, pv, vd, ef := 0, 0, 0, 0
	if p.unavailPath {
		u = 1
	}
	if p.previewPath {
		pv = 1
	}
	if p.visibleDeny {
		vd = 1
	}
	if p.embedFalse {
		ef = 1
	}
	hc := "-"
	if p.httpCode != disneyNoStatus {
		hc = strconv.Itoa(p.httpCode)
	}
	return fmt.Sprintf("web:%s.h%s.n%d.i%d.u%d%d.v%d.e%d.l%s.r%s.c%s.k%s.%s",
		orNone(p.code), hc, min(p.hops, 9), id, u, pv, vd, ef, orDash(p.localeCC), orDash(p.regionCC), orNone(p.cnbl), orNone(p.keySrc), orNone(p.bucket))
}

func disneyWebHostOK(u *url.URL) bool {
	if u == nil || !strings.EqualFold(u.Scheme, "https") || u.User != nil {
		return false
	}
	if port := u.Port(); port != "" && port != "443" {
		return false
	}
	switch strings.ToLower(strings.TrimSuffix(u.Hostname(), ".")) {
	case "www.disneyplus.com", "disneyplus.com", "preview.disneyplus.com":
		return true
	default:
		return false
	}
}

func disneyLocaleFromPath(path string) string {
	seg := strings.Trim(path, "/")
	if seg == "" {
		return ""
	}
	first, _, _ := strings.Cut(seg, "/")
	m := reDisneyLocaleSeg.FindStringSubmatch(first)
	if len(m) == 0 {
		return ""
	}
	if cc := strings.ToUpper(m[3]); validISOAlpha2(cc) {
		return cc
	}
	return ""
}

func disneyObserveWebURL(u *url.URL, p *disneyWebProbe) {
	if u == nil {
		return
	}
	if reDisneyUnavailPath.MatchString(u.Path) {
		p.unavailPath = true
	}
	if reDisneyPreviewPath.MatchString(u.Path) || strings.EqualFold(u.Query().Get("reason"), "geo") {
		p.previewPath = true
	}
	if cc := disneyLocaleFromPath(u.Path); cc != "" {
		if p.localeCC == "" {
			p.localeCC = cc
		} else if p.localeCC != cc {
			// 跨市场跳转不保留误导性的单一市场段。
			p.localeCC = ""
		}
	}
}

func parseDisneyWebBody(body []byte, p *disneyWebProbe) {
	s := string(body)
	if m := reDisneyTitle.FindStringSubmatch(s); len(m) > 1 {
		t := strings.ToLower(html.UnescapeString(m[1]))
		if strings.Contains(t, "disney+") || strings.Contains(t, "disney plus") {
			p.identity = true
		}
	}
	if reDisneyOGIdentity.MatchString(s) || reDisneyCanonical.MatchString(s) ||
		strings.Contains(s, "window.server_path") || strings.Contains(s, `"disney-svod-`) || strings.Contains(s, `\"disney-svod-`) {
		p.identity = true
	}

	if loc := reDisneyRegionMark.FindStringSubmatchIndex(s); len(loc) >= 4 && loc[0] >= 0 {
		end := min(len(s), loc[1]+4096)
		if cm := reDisneyCNBLMark.FindStringSubmatch(s[loc[1]:end]); len(cm) > 1 {
			p.cnbl = cm[1]
			if cc := strings.ToUpper(s[loc[2]:loc[3]]); validISOAlpha2(cc) {
				p.regionCC = cc
			}
		}
	}
	if reDisneyEmbedFalse.MatchString(s) {
		p.embedFalse = true
	}

	unescaped := s
	if !strings.Contains(s, `"clientApiKey"`) && strings.Contains(s, `\"clientApiKey\"`) {
		unescaped = strings.ReplaceAll(s, `\"`, `"`)
	}
	m := reDisneyClientKeyRe.FindStringSubmatch(unescaped)
	rawKey := ""
	if len(m) > 2 {
		rawKey = m[2]
		if strings.HasPrefix(strings.TrimSpace(m[1]), "disney-svod-") {
			p.clientID = strings.TrimSpace(m[1])
		}
	} else if km := reDisneyAnyAPIKeyRe.FindStringSubmatch(unescaped); len(km) > 1 {
		rawKey = km[1]
	}
	if validDisneyBrowserKey(rawKey) {
		rawKey = strings.TrimSpace(rawKey)
		if rawKey == disneyBrowserPubKey {
			p.keySrc = "page_same"
		} else {
			p.keySrc = "page_new"
			p.pageKey = rawKey
		}
	}

	visible := strings.Join(strings.Fields(html.UnescapeString(string(reDisneyTags.ReplaceAll(reDisneyStripBlock.ReplaceAll(body, []byte(" ")), []byte(" "))))), " ")
	if reDisneyVisibleDeny.MatchString(visible) || (p.unavailPath && p.identity && reDisneyGenericDeny.MatchString(visible)) {
		p.visibleDeny = true
	}
}

func probeDisneyWeb(ctx context.Context, cli *http.Client) disneyWebProbe {
	p := emptyDisneyWeb("none")
	cur := disneyWebBase
	referer := ""
	for hop := 0; hop <= disneyMaxWebHops; hop++ {
		res := disneyDoOnce(ctx, cli, http.MethodGet, cur, disneyWebHeaders(referer), nil, maxDisneyWebBody)
		if res.code == "redirect" {
			p.hops++
			next := res.finalURL
			if next == nil {
				p.code = "foreign_redirect"
				return p
			}
			disneyObserveWebURL(next, &p)
			if !disneyWebHostOK(next) {
				p.code = "foreign_redirect"
				return p
			}
			if hop == disneyMaxWebHops {
				p.code = "loop"
				return p
			}
			referer = cur
			cur = next.String()
			continue
		}
		p.httpCode, p.bucket, p.err, p.code = res.status, res.bucket, res.err, res.code
		if res.finalURL != nil {
			disneyObserveWebURL(res.finalURL, &p)
		}
		if res.cfCountry {
			p.code = "cf_country"
			return p
		}
		if res.code != "ok" {
			return p
		}
		if res.truncated && len(res.body) == maxDisneyWebBody {
			// 已达首页正文上限；保留可解析的结构信息，不把残缺文案当强证据。
			parseDisneyWebBody(res.body, &p)
			// 正文已被读满上限截断：残缺文案不足以支撑「可见拒绝」这一强证据，
			// 显式清零（而不是写一个恒为 false 的表达式），保留 unavailPath 等结构性证据。
			p.visibleDeny = false
		} else {
			parseDisneyWebBody(res.body, &p)
		}
		p.code = "ok"
		return p
	}
	p.code = "loop"
	return p
}

// ---- 编排与裁决 ----

type disneyProbeSet struct {
	web        disneyWebProbe
	reg        disneyAPIProbe
	reg2       disneyAPIProbe
	pub        disneyAPIProbe
	dev        disneyAPIProbe
	tok        disneyAPIProbe
	gql        disneyAPIProbe
	retriedKey bool
	ranLegacy  bool
}

func (s disneyProbeSet) tokens() []string {
	toks := []string{s.web.diagToken(), s.reg.diagToken("reg")}
	if s.retriedKey {
		toks = append(toks, s.reg2.diagToken("reg2"))
	}
	toks = append(toks, s.pub.diagToken("pub"))
	if s.ranLegacy {
		toks = append(toks, s.dev.diagToken("dev"), s.tok.diagToken("tok"), s.gql.diagToken("gql"))
	}
	return toks
}

func disneySessionPositive(p disneyAPIProbe) bool {
	return p.attempted && p.code == "session_ok" && p.sup == "t" && p.ccState == "ok" && p.minted != "-"
}

// disneyBlocksLegacy：明确业务结论、风控/限流/外跳及超时/取消不再回退；
// neterr / truncated 允许在 workCtx 仍有预算时尝试一次 /devices（首步失败即停）。
func disneyBlocksLegacy(code string) bool {
	switch code {
	case "challenge", "rate_limited", "timeout", "skip", "redirect",
		"loc_forbidden", "loc_unreliable", "cf_country", "conflict", "session_ok", "unsupported":
		return true
	default:
		return false
	}
}

func detectDisney(ctx context.Context, env *SharedEnv) Result {
	cli := newDisneyClient(env.BrowserTransport())
	workCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	set := disneyProbeSet{
		web: emptyDisneyWeb("skip"), reg: emptyDisneyAPI("skip"), reg2: emptyDisneyAPI("skip"),
		pub: emptyDisneyAPI("skip"), dev: emptyDisneyAPI("skip"), tok: emptyDisneyAPI("skip"), gql: emptyDisneyAPI("skip"),
	}
	type regOutcome struct {
		reg disneyAPIProbe
		pub disneyAPIProbe
	}
	webCtx, cancelWeb := context.WithCancel(workCtx)
	defer cancelWeb()
	webCh := make(chan disneyWebProbe, 1)
	regCh := make(chan regOutcome, 1)
	goSafeSend(webCh, disneyWebProbe{}, func() disneyWebProbe { return probeDisneyWeb(webCtx, cli) })
	goSafeSend(regCh, regOutcome{reg: emptyDisneyAPI("neterr"), pub: emptyDisneyAPI("skip")}, func() regOutcome {
		reg := probeDisneyRegister(workCtx, cli, disneyBrowserPubKey, "builtin", disneyWebClientID)
		pub := emptyDisneyAPI("skip")
		// reg 一旦成立立即查只读 globalization，不等待可能较慢的营销首页。
		if disneySessionPositive(reg) && reg.accessTok != "" && workCtx.Err() == nil {
			pub = probeDisneyPublic(workCtx, cli, reg.accessTok)
		}
		return regOutcome{reg: reg, pub: pub}
	})

	var (
		gotWeb bool
		gotReg bool
		ro     regOutcome
		grace  *time.Timer
		graceC <-chan time.Time
	)
	defer func() {
		if grace != nil {
			grace.Stop()
		}
	}()
	for !gotWeb || !gotReg {
		select {
		case set.web = <-webCh:
			gotWeb = true
		case ro = <-regCh:
			gotReg = true
			set.reg, set.pub = ro.reg, ro.pub
			if !gotWeb && grace == nil && (disneySessionPositive(ro.reg) || ro.reg.code == "loc_forbidden" || ro.reg.code == "loc_unreliable" || ro.reg.code == "unsupported") {
				// BAM 会话已得出确定业务结论时，只给约 1MB 营销首页 1500ms 旁证窗口，避免拖满整次超时。
				grace = time.NewTimer(1500 * time.Millisecond)
				graceC = grace.C
			}
		case <-graceC:
			graceC = nil
			cancelWeb()
			<-webCh
			set.web = emptyDisneyWeb("skip")
			gotWeb = true
		}
	}

	cur := set.reg
	// 公开浏览器密钥轮换：内置键遇鉴权/参数/路由类失败且首页给出不同且前缀合法的 disney&browser& 键时重试一次；
	// 明确位置拒绝、风控、限流与传输错不做换钥重试。
	if workCtx.Err() == nil && set.web.keySrc == "page_new" && validDisneyBrowserKey(set.web.pageKey) {
		switch cur.code {
		case "client_auth", "bad_request", "forbidden", "http_error", "no_session", "invalid_json":
			set.retriedKey = true
			set.reg2 = probeDisneyRegister(workCtx, cli, set.web.pageKey, "page", set.web.clientID)
			cur = set.reg2
			if disneySessionPositive(cur) && cur.accessTok != "" && workCtx.Err() == nil {
				set.pub = probeDisneyPublic(workCtx, cli, cur.accessTok)
			}
		}
	}

	if workCtx.Err() == nil && !disneySessionPositive(cur) && !disneyBlocksLegacy(cur.code) && !set.web.corroboratedUnavailable() {
		key, keySrc := disneyBrowserPubKey, "builtin"
		if set.web.keySrc == "page_new" && validDisneyBrowserKey(set.web.pageKey) {
			key, keySrc = set.web.pageKey, "page"
		}
		set.ranLegacy = true
		set.dev, set.tok, set.gql = probeDisneyLegacy(workCtx, cli, key, keySrc, set.web.clientID)
	}
	cancel()
	return evaluateDisney(ctx, set)
}

type disneyWeightedProbe struct {
	p      disneyAPIProbe
	isPub  bool
	weight int
}

func evaluateDisney(ctx context.Context, s disneyProbeSet) Result {
	toks := s.tokens()
	attach := func(r Result) Result {
		if r.Evidence == "" {
			r.Evidence = "Disney+ 匿名证据不足"
		}
		r.Evidence += " [" + strings.Join(toks, " ") + "]"
		return r
	}
	uncertain := func(reason, summary string, cause error) Result {
		return attach(Result{Status: StatusError, Reason: reason, Evidence: summary, Err: &disneySummaryError{summary: summary, cause: cause}})
	}

	var pos *disneyAPIProbe
	var negCC string
	var sawConflict, sawSupportedHint bool
	var denyForbid, denyUnreliable bool
	var pubOK, pubDeny bool
	var sawNoRegion, sawUnsupportedNoCC, sawNonstd, sawNoGrant bool
	rank := map[string]int{}
	var firstCause error
	causeWeight := 0
	addCause := func(err error, w int) {
		if err != nil && (firstCause == nil || w > causeWeight) {
			firstCause, causeWeight = err, w
		}
	}

	apis := []disneyWeightedProbe{{p: s.reg, weight: 3}}
	if s.retriedKey {
		apis = append(apis, disneyWeightedProbe{p: s.reg2, weight: 3})
	}
	if s.ranLegacy {
		apis = append(apis,
			disneyWeightedProbe{p: s.gql, weight: 3},
			disneyWeightedProbe{p: s.tok, weight: 2},
			disneyWeightedProbe{p: s.dev, weight: 2},
		)
	}
	if s.pub.attempted {
		apis = append(apis, disneyWeightedProbe{p: s.pub, isPub: true, weight: 2})
	}

	// Keep the cause attached to the evidence category that produced the
	// final reason. A high-weight timeout on one probe must not turn a 429 or
	// challenge verdict into a retryable timeout on another probe.
	causeFor := func(codes ...string) error {
		wanted := make(map[string]bool, len(codes))
		for _, code := range codes {
			wanted[code] = true
		}
		var cause error
		weight := -1
		for i := range apis {
			item := &apis[i]
			if item.p.err != nil && wanted[item.p.code] && item.weight > weight {
				cause, weight = item.p.err, item.weight
			}
		}
		if s.web.err != nil && wanted[s.web.code] && weight < 1 {
			cause = s.web.err
		}
		return cause
	}

	validCCs := map[string]bool{}
	for i := range apis {
		item := &apis[i]
		p := &item.p
		if !p.attempted {
			continue
		}
		addCause(p.err, item.weight)
		if p.ccState == "ok" {
			validCCs[p.cc] = true
		}
		if disneySessionPositive(*p) && pos == nil {
			pos = p
		}
		if p.sup == "t" && p.ccState == "ok" {
			sawSupportedHint = true
		}
		if p.code == "unsupported" && p.ccState == "ok" && negCC == "" {
			negCC = p.cc
		}
		if item.isPub && p.code == "pub_ok" {
			pubOK = true
		}
		switch p.code {
		case "loc_forbidden":
			if item.isPub {
				pubDeny = true
			}
			denyForbid = true
		case "loc_unreliable":
			if item.isPub {
				pubDeny = true
			}
			denyUnreliable = true
		case "cf_country":
			negCC = orFirstCC(negCC, p.cc)
			denyForbid = true
			// CloudFront 的国家封锁也必须否决正会话分支；
			// 不能只进入后续 denyForbid 分支而让 pos 提前解锁。
			pubDeny = true
			rank["cf_country"] = 1
		case "conflict":
			sawConflict = true
		case "challenge":
			rank["challenge"] = max(rank["challenge"], item.weight)
		case "rate_limited":
			rank["rate"] = max(rank["rate"], item.weight)
		case "redirect":
			rank["redirect"] = max(rank["redirect"], item.weight)
		case "client_auth":
			rank["auth"] = max(rank["auth"], item.weight)
		case "forbidden":
			rank["forbid_http"] = max(rank["forbid_http"], item.weight)
		case "http_error":
			rank["http"] = max(rank["http"], item.weight)
		case "bad_request":
			rank["business"] = max(rank["business"], item.weight)
		case "neterr", "timeout", "truncated":
			rank["net"] = max(rank["net"], item.weight)
		case "no_region":
			sawNoRegion = true
		case "unsupported":
			sawUnsupportedNoCC = true
		case "nonstd_region":
			sawNonstd = true
		case "no_grant":
			sawNoGrant = true
		case "invalid_json":
			rank["invalid"] = max(rank["invalid"], item.weight)
		}
	}
	if len(validCCs) > 1 {
		sawConflict = true
	}

	// 网页腿只作旁证/密钥发现/独立双信号不可用；网页单独失败不覆盖 BAM API 已给出的业务结论。
	addCause(s.web.err, 1)
	switch s.web.code {
	case "challenge":
		rank["challenge"] = max(rank["challenge"], 1)
	case "rate_limited":
		rank["rate"] = max(rank["rate"], 1)
	case "foreign_redirect", "loop":
		rank["redirect"] = max(rank["redirect"], 1)
	case "forbidden":
		rank["forbid_http"] = max(rank["forbid_http"], 1)
	case "http_error":
		rank["http"] = max(rank["http"], 1)
	case "neterr", "timeout":
		rank["net"] = max(rank["net"], 1)
	}

	regionSource := func(cc string) string {
		src := "disney_bam_session"
		if pubOK {
			src += "+pub"
		}
		if wcc := s.web.cc(); wcc != "" && wcc == cc && s.web.code == "ok" && s.web.identity {
			src += "+web"
		}
		return src
	}

	if pos != nil {
		cc := pos.cc
		if pubDeny {
			return attach(Result{
				Status: StatusLocked, Region: cc, Reason: "ip_blocked",
				Evidence: "Disney+ 匿名设备会话成立，但只读接口明确按位置/出口拒绝该令牌",
			})
		}
		if sawConflict {
			// Cross-API country/support conflicts remain unknown even when the
			// marketing page also fails; the page cannot resolve that conflict.
			return uncertain("region_conflict", "Disney+ 多腿会话地区或支持状态不一致", firstCause)
		}
		if s.web.strongUnavailable() {
			if pubOK {
				return attach(Result{
					Status: StatusUnlocked, Region: cc, RegionSource: regionSource(cc), Note: "网页异常",
					Reason: "disney_web_anomaly", Evidence: "Disney+ 设备会话与只读接口均受支持，营销页跳转/展示不可用",
				})
			}
			return uncertain("region_conflict", "Disney+ 设备会话与网页不可用信号互斥，缺少只读接口印证", firstCause)
		}
		return attach(Result{
			Status: StatusUnlocked, Region: cc, RegionSource: regionSource(cc),
			Reason: "disney_session_ok", Evidence: "Disney+ 匿名设备会话报告地区受支持并签发匿名授权（未验证登录、订阅与播放）",
		})
	}

	if sawConflict {
		return uncertain("region_conflict", "Disney+ 会话错误或跨源国家/支持状态冲突", firstCause)
	}
	if negCC != "" {
		return attach(Result{
			Status: StatusLocked, Region: negCC, Reason: "region_blocked",
			Evidence: "Disney+ 会话明确报告当前国家不在支持地区（inSupportedLocation=false）",
		})
	}
	if denyUnreliable || (denyForbid && (sawSupportedHint || s.web.supportedMarketHint())) {
		cc := onlyCC(validCCs)
		if cc == "" && s.web.supportedMarketHint() {
			cc = s.web.cc()
		}
		return attach(Result{
			Status: StatusLocked, Region: cc, Reason: "ip_blocked",
			Evidence: "Disney+ 明确返回 unreliable-location / 受支持市场下出口位置拒绝（IP/代理限制）",
		})
	}
	if denyForbid {
		cc := onlyCC(validCCs)
		ev := "Disney+ BAM 接口返回结构化 forbidden-location（未开放地区或被拒出口）"
		if rank["cf_country"] == 1 {
			return attach(Result{Status: StatusLocked, Region: cc, Reason: "region_blocked", Evidence: "Disney+ CloudFront 明确按访问国家封锁"})
		}
		return attach(Result{Status: StatusLocked, Region: cc, Reason: "forbidden_location", Evidence: ev})
	}
	if s.web.corroboratedUnavailable() {
		return attach(Result{
			Status: StatusLocked, Region: s.web.cc(), Reason: "region_blocked",
			Evidence: "Disney+ 同站不可用页与地区不可用文案/标记双重印证",
		})
	}

	if ctx.Err() != nil && firstCause == nil {
		firstCause = ctx.Err()
	}
	apiNet := rank["net"] >= 2
	switch {
	case rank["challenge"] >= 2 || (rank["challenge"] == 1 && rank["net"] < 2 && rank["auth"] < 2 && rank["business"] < 2 && !sawNoGrant && !sawNoRegion):
		return uncertain("challenge", "Disney+ 返回 WAF/人机校验页，无法确认地区可用性", causeFor("challenge"))
	case rank["rate"] >= 1:
		return uncertain("rate_limited", "Disney+ 请求过于频繁（429/限流）", causeFor("rate_limited"))
	case rank["redirect"] >= 2 || (rank["redirect"] == 1 && rank["net"] < 2 && rank["auth"] < 2):
		return uncertain("foreign_redirect", "Disney+ 请求发生外站、非 HTTPS 或循环跳转", causeFor("redirect", "foreign_redirect", "loop"))
	case apiNet && firstCause != nil:
		reason, summary := "request_error", "Disney+ 接口传输失败或响应截断"
		netCause := causeFor("neterr", "timeout", "truncated")
		if isDisneyTimeout(ctx, netCause) {
			reason, summary = "timeout", "Disney+ 接口探测超时"
		}
		return uncertain(reason, summary, netCause)
	case rank["auth"] >= 2:
		return uncertain("client_auth_error", "Disney+ 匿名客户端凭证被拒或已轮换（非地区结论）", causeFor("client_auth"))
	case rank["forbid_http"] >= 2 || (rank["forbid_http"] == 1 && rank["http"] < 2 && !sawNoGrant && !sawNoRegion):
		return uncertain("forbidden_ambiguous", "Disney+ 返回无结构化地区证据的 403", causeFor("forbidden"))
	case rank["http"] >= 2:
		return uncertain("http_error", "Disney+ 接口返回异常 HTTP 状态", causeFor("http_error"))
	case sawNonstd:
		return uncertain("invalid_region", "Disney+ 会话国家码不是严格 ISO-2", firstCause)
	case sawUnsupportedNoCC && (s.web.previewPath || s.web.unavailPath || s.web.cnbl == "2"):
		return uncertain("coming_soon", "Disney+ 会话报告未支持但缺有效国家码，结合预热/即将上线页保持未确认", firstCause)
	case sawNoRegion || sawUnsupportedNoCC:
		return uncertain("no_region", "Disney+ 会话缺少有效 ISO-2 国家码", firstCause)
	case sawNoGrant:
		return uncertain("insufficient_evidence", "Disney+ 会话未同时签发匿名设备授权，证据不足", firstCause)
	case s.web.previewPath || s.web.cnbl == "2":
		return uncertain("coming_soon", "Disney+ 仅见预热/即将上线信号，未获受支持会话或明确封锁", firstCause)
	case rank["net"] >= 1 && firstCause != nil:
		reason, summary := "request_error", "Disney+ 探测传输失败"
		netCause := causeFor("neterr", "timeout", "truncated")
		if isDisneyTimeout(ctx, netCause) {
			reason, summary = "timeout", "Disney+ 探测超时"
		}
		return uncertain(reason, summary, netCause)
	case rank["challenge"] == 1:
		return uncertain("challenge", "Disney+ 返回验证页，无法确认可用性", causeFor("challenge"))
	case rank["auth"] == 1:
		return uncertain("client_auth_error", "Disney+ 匿名客户端鉴权未通过，无法确认地区", causeFor("client_auth"))
	case rank["forbid_http"] == 1:
		return uncertain("forbidden_ambiguous", "Disney+ 返回无地区结论的 403", causeFor("forbidden"))
	case rank["http"] == 1 || rank["redirect"] == 1:
		return uncertain("http_error", "Disney+ 网页或接口返回异常 HTTP", causeFor("http_error", "redirect", "foreign_redirect", "loop"))
	case rank["business"] >= 1:
		return uncertain("business_error", "Disney+ GraphQL/参数返回无法定性的业务错误", causeFor("bad_request"))
	case rank["invalid"] >= 1:
		return uncertain("invalid_response", "Disney+ 响应不是完整有效 JSON", causeFor("invalid_json"))
	default:
		return uncertain("insufficient_evidence", "Disney+ 匿名地区证据不足", firstCause)
	}
}

func orFirstCC(cur, next string) string {
	if cur != "" {
		return cur
	}
	return next
}

// onlyCC 返回唯一确定的国家码；集合为空返回 ""。
// 上游在 len(validCCs) > 1 时已按 region_conflict 提前返回，这里仍显式判唯一，
// 是为了不依赖那个隐式不变量：将来若调整分支顺序，也不会退化成「随机取一个键」。
func onlyCC(ccs map[string]bool) string {
	if len(ccs) != 1 {
		return ""
	}
	for c := range ccs {
		return c
	}
	return ""
}
