package unlock

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/goccy/go-json"
)

// TikTok 匿名页地区与可用性证据说明：
//   - 访问者地区只认服务端水合状态 __UNIVERSAL_DATA_FOR_REHYDRATION__ →
//     __DEFAULT_SCOPE__["webapp.app-context"].region（旧版兼容 SIGI_STATE →
//     AppContext.appContext["$region"]）。创作者 user.region、视频 locationCreated、
//     <script id="service-region"> 的 vregion/vgeo（PoP/服务栈）、AB 实验 regions 列表
//     均不是访问者地区，绝不回退到全文首个 "region":"XX"。
//   - HTTP 200 + 仅 webapp.app-context（缺少内容/页面 scope）是 TikTok 常见软风控降级页，
//     不能因 app-context.region 有效就判 √。
//   - 风控、不可用文案只在剥离水合 JSON 后的可见 DOM / <title> / 同站跳转上判定，
//     避免视频标题或字幕中出现 "Just a moment"、"not available" 误触整页结论。
//   - 国际版 TikTok 在中国大陆、香港（2020 年退出）、印度不运营：仅当结构化访问地区
//     落在 CN/HK/IN 时要求同站阻断证据或独立地区源（落地国 / Google policies 单飞缓存）
//     印证才判 ×；未印证保持 -(suspect_region)，不把静态名单或中转标签直接当结论。
//   - /explore 遇登录墙或空壳时回退一次 /（ForYou）；硬验证、429、明确阻断或已拿到
//     健康内容页时不重复请求。匿名网页通过不等于已验证账号登录、发视频或完整推荐流。

const maxTikTokBody = 2 * 1024 * 1024

var (
	reTikTokScriptOpen = regexp.MustCompile(`(?is)<script\b[^>]*>`)
	reTikTokScriptID   = regexp.MustCompile(`(?is)(?:^|[\s])id\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))`)
	reTikTokScriptEnd  = regexp.MustCompile(`(?is)</script\b`)
	reTikTokTitle      = regexp.MustCompile(`(?is)<title\b[^>]*>(.*?)</title\s*>`)
	reTikTokSIGIAssign = regexp.MustCompile(`(?is)window\s*\[\s*['"]SIGI_STATE['"]\s*\]\s*=`)
)

// tikTokWithdrawnAlpha2 国际版 TikTok 不运营/被封禁的访问地区（RU 仅限制上传，网页浏览不列入）。
var tikTokWithdrawnAlpha2 = map[string]bool{"CN": true, "HK": true, "IN": true}

// tikTokNonContentScopes 不含公开页面业务内容的常驻上下文与纯登录/注册 scope。
var tikTokNonContentScopes = map[string]bool{
	"webapp.app-context":      true,
	"webapp.biz-context":      true,
	"webapp.i18n-translation": true,
	"seo.abtest":              true,
	"webapp.a-b":              true,
	"webapp.login":            true,
	"webapp.login-context":    true,
	"webapp.signup":           true,
	"webapp.passport":         true,
}

// tikTokCaptchaScopes 水合状态中直接表明人机验证的 scope。
var tikTokCaptchaScopes = map[string]bool{
	"webapp.captcha":        true,
	"webapp.captcha-verify": true,
	"webapp.security-check": true,
}

// tikTokStatusScopes 携带业务 statusCode 的详情 scope；非零表示单条用户/视频/话题不可用，
// 不是出口 IP 解锁证据，但在无其他健康 scope 时也不能算内容已下发。
var tikTokStatusScopes = map[string]bool{
	"webapp.user-detail":      true,
	"webapp.video-detail":     true,
	"webapp.challenge-detail": true,
}

type tikTokState struct {
	kind         string // rehydration / sigi / -
	source       string // tiktok_app_context / tiktok_sigi_context / ""
	region       string // 严格 ISO-2，未确认时为空
	regionErr    string // "" / no_region / invalid_region / invalid_state / empty_scope / truncated_state
	scopeKind    string // content / context_only / empty / -
	dataScopes   int
	captchaScope bool
	botClass     string // other / nonstd / none / -
	// 水合 <script> 内文在 body 中的区间，用于剥离后再扫描可见 DOM 文案。
	maskStart int
	maskEnd   int
}

type tikTokPageOutcome struct {
	page        string // explore / root
	code        string // 固定枚举，见 diagToken
	status      int
	region      string
	source      string
	state       tikTokState
	bytesBucket string
	err         error
}

func (o tikTokPageOutcome) healthy() bool {
	return o.code == "ok" && validISOAlpha2(o.region) && o.state.scopeKind == "content"
}

func tikTokCodeOrDash(s string) string {
	if validISOAlpha2(s) {
		return s
	}
	return "-"
}

func (o tikTokPageOutcome) diagToken() string {
	bucket := o.bytesBucket
	if bucket == "" {
		bucket = "none"
	}
	code := o.code
	if code == "" {
		code = "missing_state"
	}
	if o.state.kind != "-" && o.state.kind != "" {
		scopeKind := o.state.scopeKind
		if scopeKind == "" {
			scopeKind = "-"
		}
		bot := o.state.botClass
		if bot == "" {
			bot = "none"
		}
		return fmt.Sprintf("%s:%s/%s/%s/%s.s%d.%s.%s",
			o.page, o.state.kind, scopeKind, code, tikTokCodeOrDash(o.region), min(o.state.dataScopes, 99), bot, bucket)
	}
	return fmt.Sprintf("%s:%s.%s", o.page, code, bucket)
}

type tikTokCrossSignals struct {
	checked bool
	land    string
	gpol    string // ISO-2 / ambig / err / skip
	gdist   int
}

func (x tikTokCrossSignals) token() string {
	g := x.gpol
	if g == "" {
		if !x.checked {
			g = "skip"
		} else {
			g = "err"
		}
	}
	return fmt.Sprintf("cross:land=%s.gpol=%s.d%d", tikTokCodeOrDash(x.land), g, min(x.gdist, 9))
}

// tikTokSummaryError 只暴露固定原因与安全枚举；Unwrap 保留底层网络错误供 detectWithRetry 重试/归类。
type tikTokSummaryError struct {
	summary string
	cause   error
}

func (e *tikTokSummaryError) Error() string { return e.summary }
func (e *tikTokSummaryError) Unwrap() error { return e.cause }

func detectTikTok(ctx context.Context, env *SharedEnv) Result {
	cli := env.NewBrowserClient(5)
	explore := probeTikTokPage(ctx, cli, "explore", "https://www.tiktok.com/explore")
	root := tikTokPageOutcome{
		page:        "root",
		code:        "not_probed",
		state:       tikTokState{kind: "-", scopeKind: "-", botClass: "-"},
		bytesBucket: "none",
	}
	if tikTokShouldProbeRoot(explore.code) && ctx.Err() == nil {
		root = probeTikTokPage(ctx, cli, "root", "https://www.tiktok.com/")
	}
	return evaluateTikTokPages(ctx, env, explore, root)
}

// tikTokShouldProbeRoot 仅在登录墙/空壳/状态缺失或不可解析时回退首页；
// 明确结论、硬验证、429、HTTP/传输失败与外站跳转不再加打一次请求。
func tikTokShouldProbeRoot(code string) bool {
	switch code {
	case "login_wall", "soft_block_shell", "empty_scope", "no_region", "invalid_region",
		"invalid_state", "truncated_state", "missing_state", "bot_detected":
		return true
	default:
		return false
	}
}

func probeTikTokPage(ctx context.Context, cli *http.Client, page, targetURL string) tikTokPageOutcome {
	o := tikTokPageOutcome{
		page:  page,
		code:  "missing_state",
		state: tikTokState{kind: "-", scopeKind: "-", botClass: "-"},
	}
	headers := map[string]string{
		"Accept":                    "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
		"Accept-Language":           "en-US,en;q=0.9",
		"Sec-Fetch-Dest":            "document",
		"Sec-Fetch-Mode":            "navigate",
		"Sec-Fetch-Site":            "none",
		"Sec-Fetch-User":            "?1",
		"Upgrade-Insecure-Requests": "1",
	}
	status, body, finalURL, err := doRequestRead(ctx, cli, http.MethodGet, targetURL, headers, nil, maxTikTokBody)
	o.status = status
	o.bytesBucket = sizeBucket(len(body))
	if err != nil {
		o.err = err
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) || isTikTokNetTimeout(err) {
			o.code = "timeout"
		} else {
			o.code = "neterr"
		}
		return o
	}

	u, parseErr := url.Parse(finalURL)
	if parseErr != nil || !isTikTokTrustedURL(u) {
		o.code = "foreign_redirect"
		return o
	}

	st := extractTikTokState(body)
	o.state = st
	o.region, o.source = st.region, st.source

	visibleLower := tikTokVisibleLower(body, st)
	path := strings.ToLower(u.EscapedPath())
	if path == "" {
		path = "/"
	}
	trimmedPath := strings.TrimSuffix(path, "/")
	if trimmedPath == "" {
		trimmedPath = "/"
	}
	blockedPath := trimmedPath == "/about" || strings.HasPrefix(trimmedPath, "/about/") || strings.Contains(trimmedPath, "unavailable")
	loginPath := trimmedPath == "/login" || strings.HasPrefix(trimmedPath, "/login/") ||
		trimmedPath == "/passport/web/login" || strings.HasPrefix(trimmedPath, "/passport/login")
	captchaPath := tikTokCaptchaPath(trimmedPath)

	unavailableText := tikTokServiceUnavailableText(visibleLower)
	wafChallenge := tikTokHardChallengeText(visibleLower)
	waitGate := tikTokWaitGateText(visibleLower)

	switch {
	case blockedPath || unavailableText:
		o.code = "region_blocked"
		return o
	case status == http.StatusTooManyRequests:
		o.code = "rate_limited"
		return o
	case captchaPath || wafChallenge:
		o.code = "challenge"
		return o
	case loginPath && (status == http.StatusOK || (status >= 300 && status < 400)):
		o.code = "login_wall"
		return o
	case status == http.StatusForbidden:
		o.code = "forbidden"
		return o
	case status != http.StatusOK:
		o.code = "http_error"
		return o
	}

	// 200：优先采用结构化状态；没有完整状态时的 Please wait... 是 JS 反爬门。
	if st.regionErr == "truncated_state" {
		o.code = "truncated_state"
		return o
	}
	if st.kind == "-" {
		if waitGate {
			o.code = "bot_detected"
		} else {
			o.code = "missing_state"
		}
		return o
	}
	if st.regionErr == "invalid_state" {
		o.code = "invalid_state"
		return o
	}
	if st.captchaScope {
		o.code = "challenge"
		return o
	}
	if st.scopeKind == "empty" || st.regionErr == "empty_scope" {
		o.code = "empty_scope"
		return o
	}
	if st.scopeKind != "content" {
		o.code = "soft_block_shell"
		return o
	}
	if st.regionErr == "invalid_region" {
		o.code = "invalid_region"
		return o
	}
	if st.regionErr == "no_region" || o.region == "" {
		o.code = "no_region"
		return o
	}
	o.code = "ok"
	return o
}

func isTikTokNetTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func isTikTokTrustedURL(u *url.URL) bool {
	if u == nil || !strings.EqualFold(u.Scheme, "https") || u.User != nil {
		return false
	}
	if p := u.Port(); p != "" && p != "443" {
		return false
	}
	host := strings.ToLower(u.Hostname())
	return host == "www.tiktok.com" || host == "tiktok.com"
}

func tikTokCaptchaPath(p string) bool {
	for _, seg := range strings.Split(strings.Trim(p, "/"), "/") {
		switch seg {
		case "captcha", "verify", "security":
			return true
		}
	}
	return false
}

// findTikTokScriptByID 按 id 属性（不依赖属性顺序、单双引号）定位 <script>，
// 返回内文区间；已开标签但在读取上限内没有 </script> 时标 truncated。
func findTikTokScriptByID(body []byte, wantID string) (start, end int, found, truncated bool) {
	for off := 0; off < len(body); {
		loc := reTikTokScriptOpen.FindIndex(body[off:])
		if loc == nil {
			return 0, 0, false, false
		}
		openStart, openEnd := off+loc[0], off+loc[1]
		tag := body[openStart:openEnd]
		id := ""
		if m := reTikTokScriptID.FindSubmatch(tag); len(m) > 0 {
			id = string(m[1])
			if id == "" {
				id = string(m[2])
			}
			if id == "" {
				id = string(m[3])
			}
		}
		endLoc := reTikTokScriptEnd.FindIndex(body[openEnd:])
		if strings.EqualFold(strings.TrimSpace(id), wantID) {
			if endLoc == nil {
				return openEnd, len(body), true, true
			}
			return openEnd, openEnd + endLoc[0], true, false
		}
		if endLoc == nil {
			return 0, 0, false, false
		}
		off = openEnd + endLoc[1]
	}
	return 0, 0, false, false
}

func extractTikTokState(body []byte) tikTokState {
	if s, e, found, truncated := findTikTokScriptByID(body, "__UNIVERSAL_DATA_FOR_REHYDRATION__"); found {
		st := parseTikTokRehydration(body[s:e], truncated)
		st.maskStart, st.maskEnd = s, e
		return st
	}
	if s, e, found, truncated := findTikTokScriptByID(body, "SIGI_STATE"); found {
		st := parseTikTokSIGI(body[s:e], truncated)
		st.maskStart, st.maskEnd = s, e
		return st
	}
	if m := reTikTokSIGIAssign.FindIndex(body); m != nil {
		rest := body[m[1]:]
		i := 0
		for i < len(rest) && (rest[i] == ' ' || rest[i] == '\t' || rest[i] == '\r' || rest[i] == '\n') {
			i++
		}
		if i < len(rest) && rest[i] == '{' {
			var root map[string]json.RawMessage
			dec := json.NewDecoder(bytes.NewReader(rest[i:]))
			if err := dec.Decode(&root); err == nil {
				return classifyTikTokSIGI(root, false)
			} else if errors.Is(err, io.ErrUnexpectedEOF) {
				return classifyTikTokSIGI(nil, true)
			}
			return classifyTikTokSIGI(nil, false)
		}
	}
	return tikTokState{kind: "-", scopeKind: "-", botClass: "-"}
}

func parseTikTokRehydration(raw []byte, truncated bool) tikTokState {
	st := tikTokState{kind: "rehydration", source: "tiktok_app_context", scopeKind: "-", botClass: "none"}
	if truncated {
		st.regionErr = "truncated_state"
		return st
	}
	var root struct {
		DefaultScope map[string]json.RawMessage `json:"__DEFAULT_SCOPE__"`
	}
	if err := json.Unmarshal(bytes.TrimSpace(raw), &root); err != nil {
		st.regionErr = "invalid_state"
		return st
	}
	if len(root.DefaultScope) == 0 {
		st.scopeKind = "empty"
		st.regionErr = "empty_scope"
		return st
	}
	if rawApp, ok := root.DefaultScope["webapp.app-context"]; ok {
		var app struct {
			Region  json.RawMessage `json:"region"`
			BotType string          `json:"botType"`
		}
		if err := json.Unmarshal(rawApp, &app); err != nil {
			st.regionErr = "invalid_state"
			return st
		}
		st.botClass = classifyTikTokBotType(app.BotType)
		st.region, st.regionErr = parseTikTokRegionRaw(app.Region)
	} else {
		st.regionErr = "no_region"
	}
	for k, v := range root.DefaultScope {
		if tikTokCaptchaScopes[k] && !tikTokEmptyJSONValue(v) {
			st.captchaScope = true
			continue
		}
		if tikTokNonContentScopes[k] || tikTokEmptyJSONValue(v) {
			continue
		}
		if tikTokStatusScopes[k] && !tikTokScopeStatusOK(v) {
			continue
		}
		st.dataScopes++
	}
	if st.dataScopes > 0 {
		st.scopeKind = "content"
	} else {
		st.scopeKind = "context_only"
	}
	return st
}

func parseTikTokSIGI(raw []byte, truncated bool) tikTokState {
	if truncated {
		return classifyTikTokSIGI(nil, true)
	}
	trimmed := bytes.TrimSpace(raw)
	// 兼容 script 内直接写 window['SIGI_STATE']={...}; 的形式。
	if m := reTikTokSIGIAssign.FindIndex(trimmed); m != nil {
		trimmed = bytes.TrimLeft(trimmed[m[1]:], " \t\r\n")
	}
	var root map[string]json.RawMessage
	dec := json.NewDecoder(bytes.NewReader(trimmed))
	if err := dec.Decode(&root); err != nil {
		return classifyTikTokSIGI(nil, errors.Is(err, io.ErrUnexpectedEOF))
	}
	return classifyTikTokSIGI(root, false)
}

func classifyTikTokSIGI(root map[string]json.RawMessage, truncated bool) tikTokState {
	st := tikTokState{kind: "sigi", source: "tiktok_sigi_context", scopeKind: "-", botClass: "none"}
	if truncated {
		st.regionErr = "truncated_state"
		return st
	}
	if len(root) == 0 {
		st.scopeKind = "empty"
		st.regionErr = "invalid_state"
		return st
	}
	if rawApp, ok := root["AppContext"]; ok {
		var app struct {
			AppContext struct {
				Region  json.RawMessage `json:"$region"`
				BotType string          `json:"botType"`
			} `json:"appContext"`
		}
		if err := json.Unmarshal(rawApp, &app); err == nil {
			st.botClass = classifyTikTokBotType(app.AppContext.BotType)
			st.region, st.regionErr = parseTikTokRegionRaw(app.AppContext.Region)
		} else {
			st.regionErr = "invalid_state"
		}
	} else {
		st.regionErr = "no_region"
	}
	for _, k := range []string{"ItemModule", "ItemList", "ExploreList"} {
		if v, ok := root[k]; ok && tikTokNonEmptyContainer(v) {
			st.dataScopes++
		}
	}
	if v, ok := root["UserModule"]; ok {
		var um struct {
			Users map[string]json.RawMessage `json:"users"`
		}
		if json.Unmarshal(v, &um) == nil && len(um.Users) > 0 {
			st.dataScopes++
		}
	}
	if st.dataScopes > 0 {
		st.scopeKind = "content"
	} else {
		st.scopeKind = "context_only"
	}
	return st
}

func classifyTikTokBotType(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "":
		return "none"
	case "others":
		return "other"
	default:
		return "nonstd"
	}
}

// parseTikTokRegionRaw 只接受 JSON 字符串形式的严格 ISO-2；null/缺失/空串为 no_region，
// 数字、数组、UK/USA/XX/AN/US-EastRed 等均为 invalid_region，绝不做模糊别名映射。
func parseTikTokRegionRaw(raw json.RawMessage) (string, string) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return "", "no_region"
	}
	var s string
	if err := json.Unmarshal(trimmed, &s); err != nil {
		return "", "invalid_region"
	}
	cc := strings.ToUpper(strings.TrimSpace(s))
	if cc == "" {
		return "", "no_region"
	}
	if !validISOAlpha2(cc) {
		return "", "invalid_region"
	}
	return cc, ""
}

func tikTokEmptyJSONValue(v json.RawMessage) bool {
	t := bytes.TrimSpace(v)
	return len(t) == 0 || bytes.Equal(t, []byte("null")) || bytes.Equal(t, []byte("{}")) ||
		bytes.Equal(t, []byte("[]")) || bytes.Equal(t, []byte(`""`))
}

func tikTokNonEmptyContainer(v json.RawMessage) bool {
	if tikTokEmptyJSONValue(v) {
		return false
	}
	var m map[string]json.RawMessage
	if json.Unmarshal(v, &m) == nil {
		return len(m) > 0
	}
	var a []json.RawMessage
	if json.Unmarshal(v, &a) == nil {
		return len(a) > 0
	}
	return false
}

func tikTokScopeStatusOK(v json.RawMessage) bool {
	var meta struct {
		StatusCode json.RawMessage `json:"statusCode"`
	}
	if json.Unmarshal(v, &meta) != nil || len(bytes.TrimSpace(meta.StatusCode)) == 0 {
		return true
	}
	t := strings.Trim(string(bytes.TrimSpace(meta.StatusCode)), `"`)
	return t == "0" || t == "null"
}

// tikTokVisibleLower 生成剥离水合 JSON 后的小写文本（并统一常见撇号编码），
// 供 <title>/DOM 级风控与服务不可用文案判定，避免视频字幕文本污染整页判定。
func tikTokVisibleLower(body []byte, st tikTokState) string {
	var b []byte
	if st.maskEnd > st.maskStart && st.maskEnd <= len(body) {
		b = make([]byte, 0, len(body)-(st.maskEnd-st.maskStart))
		b = append(b, body[:st.maskStart]...)
		b = append(b, body[st.maskEnd:]...)
	} else {
		b = body
	}
	s := strings.ToLower(string(b))
	s = strings.ReplaceAll(s, "’", "'")
	s = strings.ReplaceAll(s, "&#x27;", "'")
	s = strings.ReplaceAll(s, "&#39;", "'")
	return s
}

func tikTokServiceUnavailableText(visibleLower string) bool {
	for _, p := range []string{
		"tiktok isn't available",
		"tiktok is not available",
		"tiktok is unavailable in your",
		"app-unavailable-in-region",
	} {
		if strings.Contains(visibleLower, p) {
			return true
		}
	}
	// 通用地区不可用文案只在页面本身声明（水合 JSON 已剥离），且排除单视频/单音乐提示。
	for _, p := range []string{"not available in your region", "not available in your country", "unavailable in your region"} {
		for off := 0; off < len(visibleLower); {
			i := strings.Index(visibleLower[off:], p)
			if i < 0 {
				break
			}
			at := off + i
			prefix := visibleLower[max(0, at-48):at]
			if !strings.Contains(prefix, "this video") && !strings.Contains(prefix, "video is") &&
				!strings.Contains(prefix, "video isn't") && !strings.Contains(prefix, "this sound") &&
				!strings.Contains(prefix, "sound isn't") && strings.Contains(visibleLower, "tiktok") {
				return true
			}
			off = at + len(p)
		}
	}
	return false
}

func tikTokHardChallengeText(visibleLower string) bool {
	title := ""
	if m := reTikTokTitle.FindStringSubmatch(visibleLower); len(m) > 1 {
		title = strings.TrimSpace(html.UnescapeString(m[1]))
	}
	if title == "just a moment..." || title == "access denied" || title == "verify to continue" ||
		strings.HasPrefix(title, "captcha") || strings.Contains(title, "security verification") {
		return true
	}
	if strings.TrimSpace(visibleLower) == "access denied" {
		return true
	}
	for _, p := range []string{
		"cf_chl", "verify to continue", "captcha-verify-container", "captcha_verify_container",
		`id="captcha-verify`, `id='captcha-verify`, "secsdk-captcha", "slardarwaf", "_wafchallengeid",
		"tiktok-verify-page", "access denied</h1>", "access denied</title>",
	} {
		if strings.Contains(visibleLower, p) {
			return true
		}
	}
	return false
}

func tikTokWaitGateText(visibleLower string) bool {
	if m := reTikTokTitle.FindStringSubmatch(visibleLower); len(m) > 1 {
		t := strings.TrimSpace(html.UnescapeString(m[1]))
		if t == "please wait..." || t == "please wait" {
			return true
		}
	}
	return strings.Contains(visibleLower, "<body") && strings.Contains(visibleLower, "please wait...") &&
		!strings.Contains(visibleLower, "__universal_data_for_rehydration__") && !strings.Contains(visibleLower, "sigi_state")
}

func evaluateTikTokPages(ctx context.Context, env *SharedEnv, explore, root tikTokPageOutcome) Result {
	land := ""
	if env != nil {
		land = strings.ToUpper(strings.TrimSpace(env.LandingCountry))
		if !validISOAlpha2(land) {
			land = ""
		}
	}
	cross := tikTokCrossSignals{land: land}
	pages := [2]tikTokPageOutcome{explore, root}

	anyRegion := firstNonEmpty(explore.region, root.region)
	anySource := explore.source
	if explore.region == "" {
		anySource = root.source
	}
	attach := func(r Result) Result {
		if r.Region == "" {
			r.Region = anyRegion
			if r.Region != "" {
				r.RegionSource = anySource
			}
		}
		if r.PageRegion == "" {
			r.PageRegion = r.Region
		}
		if r.Evidence == "" {
			r.Evidence = "TikTok 匿名页面证据不足"
		}
		r.Evidence += " [" + explore.diagToken() + " " + root.diagToken() + " " + cross.token() + "]"
		return r
	}
	uncertain := func(reason, summary string, cause error) Result {
		return attach(Result{
			Status:   StatusError,
			Reason:   reason,
			Err:      &tikTokSummaryError{summary: summary, cause: cause},
			Evidence: summary,
		})
	}

	// 1) 同站 /about、unavailable 跳转或可见 DOM 的 TikTok 服务不可用声明是平台直接结论。
	for _, p := range pages {
		if p.code == "region_blocked" {
			return attach(Result{
				Status:       StatusLocked,
				Region:       p.region,
				RegionSource: p.source,
				Reason:       "region_blocked",
				Evidence:     "TikTok 同站不可用跳转或页面明确声明当前地区不可用",
			})
		}
	}

	// 2) 健康内容页 + 结构化访问者地区。
	var cand *tikTokPageOutcome
	for i := range pages {
		if pages[i].healthy() {
			cand = &pages[i]
			break
		}
	}
	if cand != nil {
		reg := cand.region
		if tikTokWithdrawnAlpha2[reg] {
			cross.checked = true
			gpolCC := ""
			if ctx.Err() == nil && env != nil {
				if ev, err := env.getGoogleCountryEvidence(ctx); ev.distinct > 0 || err == nil {
					cross.gdist = ev.distinct
					switch {
					case ev.alpha2 != "":
						gpolCC, cross.gpol = ev.alpha2, ev.alpha2
					case ev.distinct > 1:
						cross.gpol = "ambig"
					default:
						cross.gpol = "err"
					}
				} else {
					cross.gpol = "err"
				}
			} else {
				cross.gpol = "err"
			}
			if land == reg || (gpolCC != "" && gpolCC == reg) {
				return attach(Result{
					Status:       StatusLocked,
					Region:       reg,
					RegionSource: cand.source,
					Reason:       "region_blocked",
					Evidence:     "TikTok 自识别访问地区在国际版停用/封禁名单（CN/HK/IN）且独立地区证据印证",
				})
			}
			r := uncertain("suspect_region",
				fmt.Sprintf("TikTok 自识别访问地区 %s 在国际版停用/封禁名单，缺少独立地区印证", reg), nil)
			r.Region, r.PageRegion, r.RegionSource = reg, reg, cand.source
			return r
		}
		stateLabel := "水合状态 webapp.app-context"
		if cand.state.kind == "sigi" {
			stateLabel = "SIGI_STATE AppContext"
		}
		return attach(Result{
			Status:       StatusUnlocked,
			Region:       reg,
			RegionSource: cand.source,
			Reason:       "tiktok_region_ok",
			Evidence:     "TikTok " + stateLabel + " 访问地区有效且匿名页面含内容 scope（未验证登录与播放）",
		})
	}

	// 3) 无健康内容页：保留可重试网络原因，区分限流/验证/软降级、登录墙、HTTP/外跳与证据不足。
	reason, summary, cause := tikTokUncertainChoice(pages)
	return uncertain(reason, summary, cause)
}

func tikTokUncertainChoice(pages [2]tikTokPageOutcome) (reason, summary string, cause error) {
	find := func(codes ...string) (tikTokPageOutcome, bool) {
		for _, want := range codes {
			for _, p := range pages {
				if p.code == want {
					return p, true
				}
			}
		}
		return tikTokPageOutcome{}, false
	}
	if _, ok := find("rate_limited"); ok {
		return "rate_limited", "TikTok 返回 HTTP 429，无法确认可用性", nil
	}
	if p, ok := find("challenge"); ok {
		return "challenge", "TikTok 返回人机验证/WAF 页面，无法确认可用性", p.err
	}
	if p, ok := find("forbidden"); ok {
		return "forbidden_ambiguous", "TikTok 返回无地区结论的 HTTP 403，无法区分风控与限制", p.err
	}
	if p, ok := find("bot_detected"); ok {
		return "bot_detected", "TikTok 返回 JS 等待/反爬门，未下发可验证内容页", p.err
	}
	if p, ok := find("soft_block_shell"); ok {
		return "soft_block_shell", "TikTok 仅下发 app-context 空壳、缺少内容 scope（疑似软风控降级）", p.err
	}
	if p, ok := find("timeout", "neterr"); ok {
		cause := p.err
		if p.code == "timeout" {
			if cause == nil {
				cause = context.DeadlineExceeded
			}
			return "timeout", "TikTok 请求超时", cause
		}
		return "request_error", "TikTok 请求传输失败", cause
	}
	if p, ok := find("http_error"); ok {
		return "http_error", fmt.Sprintf("TikTok HTTP %d，无法判断地区限制", p.status), nil
	}
	if _, ok := find("foreign_redirect"); ok {
		return "foreign_redirect", "TikTok 重定向到非受信主机或降级连接，无法确认可用性", nil
	}
	if _, ok := find("login_wall"); ok {
		return "login_wall", "TikTok 匿名访问进入登录墙，缺少可验证的匿名内容页", nil
	}
	if _, ok := find("truncated_state"); ok {
		return "truncated_state", "TikTok 水合状态在读取上限内未闭合，拒绝按残缺状态判定", nil
	}
	if p, ok := find("invalid_region"); ok {
		return "invalid_region", "TikTok " + p.page + " 页 app-context.region 不是有效 ISO-2 国家码", nil
	}
	if _, ok := find("no_region"); ok {
		return "no_region", "TikTok 结构化 app-context 缺少访问者地区", nil
	}
	if _, ok := find("invalid_state", "empty_scope"); ok {
		return "invalid_state", "TikTok 水合状态无法解析或缺少 __DEFAULT_SCOPE__", nil
	}
	return "insufficient_evidence", "TikTok 页面缺少可验证的水合状态与内容证据", nil
}
