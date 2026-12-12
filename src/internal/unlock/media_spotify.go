package unlock

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/andybalholm/brotli"
	"github.com/goccy/go-json"
)

// Spotify 列口径（匿名只读证据；绝不传 email、绝不 POST 注册）：
//
// 三源并发：
//   1) web：桌面浏览器 TLS 请求 https://www.spotify.com/premium/，进程内 CookieJar，同站 HTTPS
//      手工跟随至多 4 跳（支持相对 Location）。分别记录路径市场段、sp_m / spot Cookie、
//      why-not-available 页与 open.spotify.com/recaptcha/fraud 或边缘挑战。
//   2) api：只读 GET https://spclient.wg.spotify.com/signup/public/v1/account/?validate=1&key=…
//      （Web 公开校验端点 + X-Client-Id）。is_country_launched 用 *bool 区分「缺失」与 false：
//      - false 或 status ∈ {120, 320}：明确国家未上线 / 区域阻断；
//      - status ∈ {1, 20, 311}：空校验请求的正常字段校验结果，端点可达且未判未上线；
//      - key/鉴权拒绝、403、429、其他未知 status、非 JSON：不作锁区证据。
//      （旧脚本向该端点 POST 假资料：status=1 时实际是创建账号，且存在邮箱枚举语义，本实现不采用。）
//   3) acc：无 key 的 https://accounts.spotify.com/status，仅从 sp-bootstrap-data 属性（或顶层 JSON）
//      读取 geoLocationCountryCode，不扫国家下拉表或任意 "country" 字段。
//
// 判定：
//   - √ <CC>：api 明确 is_country_launched=true 或返回正常校验码，主访问国严格 ISO-2，
//     已就位的 acc / 无歧义 web 市场不冲突。
//   - √(网页异常) <CC>：web 落入 /why-not-available/（含 /int/why-not-available/），但 api 明确
//     支持该非 CN/RU 访问国且 acc 不冲突——2026-02 Spotify 官方社区确认过 BG/IT/AU/SK 等已上线市场
//     网页误跳 why-not-available，故该页单源绝不直接判 ×。
//   - √(注册未核实) <CC>：api 因 key 轮换 / 风控 / 限流 / 传输未给出结论，但无阻断页，且非 CN/RU
//     的 web 市场与 acc 地区一致（或 acc 不可用而同次 web 路径与 Cookie 双信号一致且页面身份成立）。
//   - ×：api 明确未上线/120/320；或 why-not-available 获 acc=CN/RU 与同向市场印证。单一
//     why-not-available、单一 CN/RU/INT Cookie 或路径未印证保持 -(suspect_region)。
//   - -：recaptcha/挑战、429、无结论 403、HTTP/外跳/降级、传输失败、多源冲突、缺有效访问国。
//
// 边界：市场/注册可用 ≠ 账号当前资料国可改区、当地支付可购 Premium、家庭组地址核验或曲目/有声书目录可播。
// 隐私：不输出原始 JSON、errors 文案、Cookie 原值、跳转 query 或 flowCtx / device id，只输出白名单 token。

const (
	maxSpotifyWebBody   = 256 * 1024
	maxSpotifyAPIBody   = 64 * 1024
	maxSpotifyAccBody   = 128 * 1024
	spotifyMaxWebHops   = 4
	spotifyAccFastWait  = 200 * time.Millisecond
	spotifyAccGrace     = 1200 * time.Millisecond
	spotifySignupAPIKey = "142b583129b2df829de3656f9eb484e6" // 公开 Web 校验 key；失效时仅降级不判锁
	spotifySignupClient = "9a8d2f0ce77a4e248bb71fefcb557637"
)

var (
	reSpotTitle         = regexp.MustCompile(`(?is)<title\b[^>]*>(.*?)</title\s*>`)
	reSpotOGSite        = regexp.MustCompile(`(?i)property=["']og:site_name["'][^>]*content=["']spotify["']|content=["']spotify["'][^>]*property=["']og:site_name["']`)
	reSpotCanonical     = regexp.MustCompile(`(?i)<link\b[^>]*rel=["']canonical["'][^>]*href=["']https://(?:www\.)?spotify\.com/`)
	reSpotMarketPage    = regexp.MustCompile(`^/([A-Za-z]{2}(?:-(?:[A-Za-z]{2}|[0-9]{3}))?)(?:/(premium|signup|free|why-not-available)(?:/|$)|/?$)`)
	reSpotWhyNotPath    = regexp.MustCompile(`(?i)^(?:/[A-Za-z0-9-]+)?/why-not-available/?$`)
	reSpotSegPair       = regexp.MustCompile(`^([a-z]{2})-([a-z]{2}|[0-9]{3})$`)
	reSpotBootstrapAttr = regexp.MustCompile(`(?is)\bsp-bootstrap-data\s*=\s*(?:'([^']*)'|"([^"]*)")`)
	reSpotUnavailable   = regexp.MustCompile(`(?i)\bspotify\s+(?:is\s+currently\s+not\s+available|is\s+not\s+available|isn't\s+available)\s+in\s+your\s+country(?:\s+yet)?\b`)
)

type spotRegion struct {
	cc    string
	state string // ok / ambig / nonstd / invalid / -
}

type spotWebProbe struct {
	code        string // ok / why_not_available / recaptcha / login_redirect / challenge / rate_limited / forbidden / http_error / foreign_redirect / loop / neterr / timeout
	status      int
	hops        int
	identity    string // full / partial / none
	route       spotRegion
	cookie      spotRegion
	whyPath     bool
	blockedCopy bool
	truncated   bool // 网页正文读满上限被截断（结论需降级）
	bucket      string
	err         error
}

func (p spotWebProbe) region() (string, string) {
	r, c := p.route, p.cookie
	switch {
	case r.state == "ok" && c.state == "ok":
		if r.cc != c.cc {
			return r.cc, "conflict"
		}
		return r.cc, "both"
	case r.state == "ok" && c.state == "ambig" && r.cc == c.cc:
		return r.cc, "both"
	case c.state == "ok" && r.state == "ambig" && r.cc == c.cc:
		return c.cc, "both"
	case r.state == "ok":
		return r.cc, "route"
	case c.state == "ok":
		return c.cc, "cookie"
	case r.state == "ambig" || c.state == "ambig":
		cc := r.cc
		if cc == "" {
			cc = c.cc
		}
		return cc, "ambig"
	case r.state == "nonstd" || c.state == "nonstd":
		return "", "nonstd"
	case r.state == "invalid" || c.state == "invalid":
		return "", "invalid"
	default:
		return "", "-"
	}
}

func (p spotWebProbe) diagToken() string {
	code := p.code
	if code == "" {
		code = "none"
	}
	if code != "ok" && code != "why_not_available" {
		return fmt.Sprintf("web:%s.h%d.%s", code, min(p.hops, 9), orNone(p.bucket))
	}
	cc, rc := p.region()
	if rc == "" {
		rc = "-"
	}
	bc := 0
	if p.blockedCopy {
		bc = 1
	}
	tr := 0
	if p.truncated {
		tr = 1
	}
	return fmt.Sprintf("web:%s/%s/%s.%s/r:%s.%s/c:%s.%s.b%d.t%d.h%d.%s",
		code, orNone(p.identity), orDash(cc), rc,
		orDash(p.route.cc), p.route.state, orDash(p.cookie.cc), p.cookie.state, bc, tr, min(p.hops, 9), orNone(p.bucket))
}

type spotAPIProbe struct {
	code       string // launched / not_launched / validated / status_other / key_or_auth / invalid_json / challenge / rate_limited / forbidden / http_error / foreign_redirect / neterr / timeout
	httpStatus int
	cc         string
	ccState    string // ok / invalid / -
	launched   string // t / f / -
	appStatus  int    // -1 when absent/non-int
	bucket     string
	err        error
}

func (p spotAPIProbe) diagToken() string {
	code := p.code
	if code == "" {
		code = "none"
	}
	launched := p.launched
	if launched == "" {
		launched = "-"
	}
	st := "-"
	if p.appStatus >= 0 {
		st = fmt.Sprintf("%d", min(p.appStatus, 9999))
	}
	cc := "-"
	if p.ccState == "invalid" {
		cc = "invalid"
	} else {
		cc = orDash(p.cc)
	}
	return fmt.Sprintf("api:%s.%s.l%s.s%s.%s", code, cc, launched, st, orNone(p.bucket))
}

type spotAccProbe struct {
	code   string // ok / invalid / no_geo / challenge / rate_limited / forbidden / http_error / foreign_redirect / neterr / timeout / skip
	cc     string
	bucket string
	err    error
}

func (p spotAccProbe) diagToken() string {
	code := p.code
	if code == "" {
		code = "skip"
	}
	return fmt.Sprintf("acc:%s.%s.%s", code, orDash(p.cc), orNone(p.bucket))
}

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

type spotifySummaryError struct {
	summary string
	cause   error
}

func (e *spotifySummaryError) Error() string { return e.summary }
func (e *spotifySummaryError) Unwrap() error { return e.cause }

func detectSpotify(ctx context.Context, env *SharedEnv) Result {
	newNoRedirect := func() *http.Client {
		cli := &http.Client{
			Transport: env.BrowserTransport(),
			Timeout:   0,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
		if jar, err := cookiejar.New(nil); err == nil {
			cli.Jar = jar
		}
		return cli
	}

	workCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	webCh := make(chan spotWebProbe, 1)
	apiCh := make(chan spotAPIProbe, 1)
	accCh := make(chan spotAccProbe, 1)
	goSafeSend(webCh, spotWebProbe{}, func() spotWebProbe { return probeSpotifyWeb(workCtx, newNoRedirect()) })
	goSafeSend(apiCh, spotAPIProbe{}, func() spotAPIProbe { return probeSpotifyAPI(workCtx, newNoRedirect()) })
	goSafeSend(accCh, spotAccProbe{}, func() spotAccProbe { return probeSpotifyAccounts(workCtx, newNoRedirect()) })

	var web spotWebProbe
	var api spotAPIProbe
	for webCh != nil || apiCh != nil {
		select {
		case web = <-webCh:
			webCh = nil
		case api = <-apiCh:
			apiCh = nil
			if api.code == "not_launched" && webCh != nil && ctx.Err() == nil {
				// 注册端点已明确未上线：不为挂起的网页跳页多等整个超时窗。
				timer := time.NewTimer(spotifyAccFastWait)
				select {
				case web = <-webCh:
					webCh = nil
					timer.Stop()
				case <-timer.C:
					cancel()
					web = <-webCh
					webCh = nil
				case <-workCtx.Done():
					timer.Stop()
				}
			}
		}
	}

	var acc spotAccProbe
	select {
	case acc = <-accCh:
	default:
		if spotifyNeedsAccounts(ctx, web, api) {
			timer := time.NewTimer(spotifyAccGrace)
			select {
			case acc = <-accCh:
				timer.Stop()
			case <-timer.C:
				cancel()
				acc = <-accCh
			case <-workCtx.Done():
				timer.Stop()
				acc = <-accCh
			}
		} else {
			// api 已给出明确结论：仅给已在途的无 key acc 短快等窗口做交叉核对，超时记 skip。
			timer := time.NewTimer(spotifyAccFastWait)
			select {
			case acc = <-accCh:
				timer.Stop()
			case <-timer.C:
				cancel()
				acc = <-accCh
			case <-workCtx.Done():
				timer.Stop()
				acc = <-accCh
			}
		}
	}
	return evaluateSpotify(ctx, web, api, acc)
}

func spotifyNeedsAccounts(parent context.Context, web spotWebProbe, api spotAPIProbe) bool {
	if parent.Err() != nil {
		return false
	}
	if api.code == "not_launched" {
		return false
	}
	if web.code == "why_not_available" || web.blockedCopy {
		return true
	}
	if api.code != "launched" && api.code != "validated" {
		return true
	}
	if api.ccState != "ok" {
		return true
	}
	// CN/RU 在缺省 launched 字段的 validated 响应下需要旁证。
	if api.launched != "t" && (api.cc == "CN" || api.cc == "RU") {
		return true
	}
	_, webState := web.region()
	return webState == "ambig" || webState == "conflict"
}

// parseSpotifyMarketSegment 解析 www.spotify.com 国家段（国家在前）与 sp_m Cookie：
//   - us / ng / tr-tr / us-en / tw-zh：首段为严格 ISO-2 且后缀非国家或与首段相同 → ok；
//   - us-es / br-pt / pt-br / es-419（两段均为有效国家且不同，或数字区域语言标签）：保留首段候选但记 ambig，
//     不单独定国，须由另一信号印证；
//   - int / intl / row / latam / en / zh 等非国家市场或纯语言段 → nonstd；UK / XX 等两字母非 ISO-2 → invalid。
func parseSpotifyMarketSegment(seg string) spotRegion {
	s := strings.ToLower(strings.TrimSpace(seg))
	if s == "" {
		return spotRegion{state: "-"}
	}
	switch s {
	case "int", "intl", "row", "latam", "global", "world":
		return spotRegion{state: "nonstd"}
	}
	if len(s) == 2 && isLowerAlpha2(s) {
		if cc, ok := spotifyMarketISO(s); ok {
			return spotRegion{cc: cc, state: "ok"}
		}
		return spotRegion{state: "invalid"}
	}
	m := reSpotSegPair.FindStringSubmatch(s)
	if m == nil {
		if strings.HasPrefix(s, "int-") || strings.HasPrefix(s, "row-") {
			return spotRegion{state: "nonstd"}
		}
		return spotRegion{state: "nonstd"}
	}
	first, ok := spotifyMarketISO(m[1])
	if !ok {
		return spotRegion{state: "invalid"}
	}
	second := m[2]
	if len(second) == 3 {
		return spotRegion{cc: first, state: "ambig"}
	}
	secondCC := strings.ToUpper(second)
	if secondCC == first {
		return spotRegion{cc: first, state: "ok"}
	}
	// 第二段可能是语言码（如 /ua-uk/ 为乌克兰的乌克兰语页）：uk 在此不映射 GB，
	// 仅严格 ISO 国家码且与首段不同才视为双国家歧义。
	if validISOAlpha2(secondCC) {
		return spotRegion{cc: first, state: "ambig"}
	}
	return spotRegion{cc: first, state: "ok"}
}

// spotifyMarketISO 仅用于 Spotify 自家 URL 市场段与市场 Cookie 的国家槽位：
// 英国 storefront 使用 /uk/ 与 sp_m=uk（ISO 3166-1 保留码 UK），映射为正式码 GB；
// api / accounts 的 ISO 国家字段不走此别名，仍由 validISOAlpha2 严格拒绝 UK。
func spotifyMarketISO(lowerAlpha2 string) (string, bool) {
	if lowerAlpha2 == "uk" {
		return "GB", true
	}
	cc := strings.ToUpper(lowerAlpha2)
	return cc, validISOAlpha2(cc)
}

func isLowerAlpha2(s string) bool {
	return len(s) == 2 && s[0] >= 'a' && s[0] <= 'z' && s[1] >= 'a' && s[1] <= 'z'
}

func mergeSpotRegion(dst *spotRegion, next spotRegion) {
	if next.state == "-" || next.state == "" {
		return
	}
	if dst.state == "" || dst.state == "-" {
		*dst = next
		return
	}
	if dst.state == "ok" && next.state == "ok" && dst.cc != next.cc {
		// 同页多个不同有效市场 Cookie：以非 ok 标记冲突，避免取首个。
		*dst = spotRegion{cc: dst.cc, state: "ambig"}
		return
	}
	if dst.state != "ok" && next.state == "ok" {
		*dst = next
	}
}

func spotifyCookieRegion(c *http.Cookie) spotRegion {
	switch strings.ToLower(c.Name) {
	case "sp_m":
		return parseSpotifyMarketSegment(c.Value)
	case "spot":
		raw, err := url.QueryUnescape(strings.TrimSpace(c.Value))
		if err != nil {
			raw = c.Value
		}
		var v struct {
			M string `json:"m"`
		}
		if json.Unmarshal([]byte(raw), &v) != nil || v.M == "" {
			return spotRegion{state: "-"}
		}
		return parseSpotifyMarketSegment(v.M)
	default:
		return spotRegion{state: "-"}
	}
}

func probeSpotifyWeb(ctx context.Context, cli *http.Client) spotWebProbe {
	p := spotWebProbe{code: "ok", identity: "none", route: spotRegion{state: "-"}, cookie: spotRegion{state: "-"}}
	cur, _ := url.Parse("https://www.spotify.com/premium/")
	for hop := 1; hop <= spotifyMaxWebHops; hop++ {
		p.hops = hop
		spotifyObserveWebPath(cur, &p)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, cur.String(), nil)
		if err != nil {
			return spotifyWebFail(p, "neterr", err)
		}
		req.Header.Set("User-Agent", defaultDesktopUA)
		req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
		req.Header.Set("Accept-Language", "en-US,en;q=0.9")
		req.Header.Set("Accept-Encoding", "gzip, br")
		req.Header.Set("Sec-Fetch-Dest", "document")
		req.Header.Set("Sec-Fetch-Mode", "navigate")
		req.Header.Set("Sec-Fetch-Site", "none")
		req.Header.Set("Upgrade-Insecure-Requests", "1")

		resp, err := cli.Do(req)
		if err != nil {
			if isSpotTimeout(ctx, err) {
				return spotifyWebFail(p, "timeout", err)
			}
			return spotifyWebFail(p, "neterr", err)
		}
		p.status = resp.StatusCode
		for _, c := range resp.Cookies() {
			mergeSpotRegion(&p.cookie, spotifyCookieRegion(c))
		}

		if resp.StatusCode >= 300 && resp.StatusCode < 400 {
			loc := resp.Header.Get("Location")
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4*1024))
			_ = resp.Body.Close()
			if loc == "" {
				p.code = "http_error"
				p.bucket = "none"
				return p
			}
			ref, parseErr := url.Parse(loc)
			if parseErr != nil {
				return spotifyWebFail(p, "foreign_redirect", nil)
			}
			next := cur.ResolveReference(ref)
			kind := classifySpotifyWebHop(next)
			spotifyObserveWebPath(next, &p)
			if kind != "ok" {
				p.code = kind
				p.bucket = "none"
				return p
			}
			if hop == spotifyMaxWebHops {
				p.code = "loop"
				p.bucket = "none"
				return p
			}
			cur = next
			continue
		}

		maxRead := maxSpotifyWebBody
		if resp.StatusCode != http.StatusOK {
			maxRead = 64 * 1024
		}
		if p.whyPath {
			p.code = "why_not_available"
		}
		body, truncated, readErr := spotifyReadBody(resp, maxRead)
		p.bucket = sizeBucket(len(body))
		normLower := strings.ToLower(string(body))

		if p.code != "why_not_available" {
			switch {
			case spotifyRecaptchaOrFraud(cur, normLower):
				p.code = "recaptcha"
				return p
			case spotifyWAFChallenge(normLower):
				p.code = "challenge"
				return p
			case resp.StatusCode == http.StatusTooManyRequests:
				p.code = "rate_limited"
				return p
			case resp.StatusCode == http.StatusForbidden:
				p.code = "forbidden"
				return p
			case resp.StatusCode != http.StatusOK:
				p.code = "http_error"
				return p
			}
		} else {
			// whyPath（/why-not-available/）此前把所有 >=400 都归成 http_error，
			// 于是 429 与 403 丢掉了「限流」「模糊拒绝」这两条更精确、也更能指导重试的结论。
			switch {
			case spotifyRecaptchaOrFraud(cur, normLower):
				p.code = "recaptcha"
				return p
			case spotifyWAFChallenge(normLower):
				p.code = "challenge"
				return p
			case resp.StatusCode == http.StatusTooManyRequests:
				p.code = "rate_limited"
				return p
			case resp.StatusCode == http.StatusForbidden:
				p.code = "forbidden"
				return p
			case resp.StatusCode >= 400:
				p.code = "http_error"
				return p
			}
		}

		p.identity = classifySpotifyWebIdentity(cur, string(body), normLower)
		// 页面被读满上限截断：身份/拒绝文案都可能出现在被裁掉的尾部，不能据「没找到」下结论。
		if truncated {
			p.truncated = true
		}
		visible := youTubeVisibleText(string(body))
		if reSpotUnavailable.MatchString(visible) {
			p.blockedCopy = true
			if p.code == "ok" && p.identity == "full" {
				p.code = "why_not_available"
			}
		}
		if readErr != nil {
			if isSpotTimeout(ctx, readErr) {
				return spotifyWebFail(p, "timeout", readErr)
			}
			return spotifyWebFail(p, "neterr", readErr)
		}
		return p
	}
	p.code = "loop"
	return p
}

func spotifyWebFail(p spotWebProbe, code string, err error) spotWebProbe {
	p.code = code
	p.err = err
	if p.bucket == "" {
		p.bucket = "none"
	}
	return p
}

func classifySpotifyWebHop(u *url.URL) string {
	if u == nil || !strings.EqualFold(u.Scheme, "https") || u.User != nil {
		return "foreign_redirect"
	}
	if port := u.Port(); port != "" && port != "443" {
		return "foreign_redirect"
	}
	switch strings.ToLower(u.Hostname()) {
	case "www.spotify.com", "spotify.com":
		return "ok"
	case "open.spotify.com":
		if strings.HasPrefix(strings.ToLower(u.Path), "/recaptcha/") {
			return "recaptcha"
		}
		return "foreign_redirect"
	case "accounts.spotify.com":
		return "login_redirect"
	default:
		return "foreign_redirect"
	}
}

func spotifyObserveWebPath(u *url.URL, p *spotWebProbe) {
	if u == nil {
		return
	}
	host := strings.ToLower(u.Hostname())
	if host != "www.spotify.com" && host != "spotify.com" {
		return
	}
	path := strings.ToLower(u.Path)
	p.whyPath = reSpotWhyNotPath.MatchString(path)
	if p.whyPath {
		return
	}
	if m := reSpotMarketPage.FindStringSubmatch(path); m != nil {
		mergeSpotRegion(&p.route, parseSpotifyMarketSegment(m[1]))
	}
}

func spotifyRecaptchaOrFraud(u *url.URL, lower string) bool {
	if u != nil && strings.HasPrefix(strings.ToLower(u.Path), "/recaptcha/fraud") {
		return true
	}
	return strings.Contains(lower, "/recaptcha/fraud?") ||
		(strings.Contains(lower, "g-recaptcha") && strings.Contains(lower, "fraud")) ||
		strings.Contains(lower, `id="recaptcha-fraud"`)
}

func spotifyWAFChallenge(lower string) bool {
	if strings.Contains(lower, "cf_chl") || strings.Contains(lower, "verify to continue") {
		return true
	}
	if m := reSpotTitle.FindStringSubmatch(lower); len(m) > 1 {
		t := strings.TrimSpace(m[1])
		return t == "just a moment..." || t == "access denied" || t == "attention required!"
	}
	return strings.HasPrefix(strings.TrimSpace(lower), "just a moment...")
}

func classifySpotifyWebIdentity(u *url.URL, s, lower string) string {
	titleSpot := false
	if m := reSpotTitle.FindStringSubmatch(lower); len(m) > 1 && strings.Contains(m[1], "spotify") {
		titleSpot = true
	}
	isHTML := strings.Contains(lower, "<html") || titleSpot
	if isHTML && (titleSpot || reSpotOGSite.MatchString(s) || reSpotCanonical.MatchString(s) || strings.Contains(lower, `property="og:title"`)) && strings.Contains(lower, "spotify") {
		return "full"
	}
	if u != nil && (strings.Contains(lower, "spotify.com") || strings.Contains(lower, "spotify")) {
		return "partial"
	}
	return "none"
}

func probeSpotifyAPI(ctx context.Context, cli *http.Client) spotAPIProbe {
	p := spotAPIProbe{code: "none", ccState: "-", launched: "-", appStatus: -1}
	target := "https://spclient.wg.spotify.com/signup/public/v1/account/?validate=1&key=" + spotifySignupAPIKey
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return spotifyAPIFail(p, "neterr", err)
	}
	req.Header.Set("User-Agent", defaultDesktopUA)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Accept-Language", "en")
	req.Header.Set("Accept-Encoding", "gzip, br")
	req.Header.Set("X-Client-Id", spotifySignupClient)
	req.Header.Set("Origin", "https://www.spotify.com")
	req.Header.Set("Referer", "https://www.spotify.com/")

	resp, err := cli.Do(req)
	if err != nil {
		if isSpotTimeout(ctx, err) {
			return spotifyAPIFail(p, "timeout", err)
		}
		return spotifyAPIFail(p, "neterr", err)
	}
	p.httpStatus = resp.StatusCode
	if kind := classifySpotifyAPIFinalURL(resp); kind != "ok" {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4*1024))
		_ = resp.Body.Close()
		return spotifyAPIFail(p, kind, nil)
	}
	body, _, readErr := spotifyReadBody(resp, maxSpotifyAPIBody)
	p.bucket = sizeBucket(len(body))
	trimmed := bytes.TrimSpace(body)
	lower := strings.ToLower(string(body))
	if len(trimmed) > 0 && trimmed[0] == '<' {
		if spotifyWAFChallenge(lower) || strings.Contains(lower, "g-recaptcha") || strings.Contains(lower, "captcha") {
			p.code = "challenge"
		} else if resp.StatusCode == http.StatusTooManyRequests {
			p.code = "rate_limited"
		} else if resp.StatusCode == http.StatusForbidden {
			p.code = "forbidden"
		} else if resp.StatusCode != http.StatusOK {
			p.code = "http_error"
		} else {
			p.code = "invalid_json"
		}
		return p
	}
	if readErr != nil {
		if isSpotTimeout(ctx, readErr) {
			return spotifyAPIFail(p, "timeout", readErr)
		}
		return spotifyAPIFail(p, "neterr", readErr)
	}
	if resp.StatusCode == http.StatusTooManyRequests {
		p.code = "rate_limited"
		return p
	}

	var payload struct {
		Status            *int            `json:"status"`
		Country           json.RawMessage `json:"country"`
		IsCountryLaunched *bool           `json:"is_country_launched"`
		Error             json.RawMessage `json:"error"`
	}
	if len(trimmed) == 0 || trimmed[0] != '{' || json.Unmarshal(trimmed, &payload) != nil {
		switch resp.StatusCode {
		case http.StatusForbidden, http.StatusUnauthorized:
			p.code = "forbidden"
		case http.StatusBadRequest:
			p.code = "key_or_auth"
		default:
			if resp.StatusCode != http.StatusOK {
				p.code = "http_error"
			} else {
				p.code = "invalid_json"
			}
		}
		return p
	}
	if payload.Status != nil {
		p.appStatus = *payload.Status
	}
	if payload.IsCountryLaunched != nil {
		if *payload.IsCountryLaunched {
			p.launched = "t"
		} else {
			p.launched = "f"
		}
	}
	if len(payload.Country) > 0 && !bytes.Equal(bytes.TrimSpace(payload.Country), []byte("null")) {
		var rawCC string
		if json.Unmarshal(payload.Country, &rawCC) == nil {
			cc := strings.ToUpper(strings.TrimSpace(rawCC))
			if cc != "" {
				if validISOAlpha2(cc) {
					p.cc, p.ccState = cc, "ok"
				} else {
					p.ccState = "invalid"
				}
			}
		} else {
			p.ccState = "invalid"
		}
	}

	// 明确未上线/阻断优先于 HTTP 层归类（部分部署以非 200 包业务码）。
	if p.launched == "f" || p.appStatus == 120 || p.appStatus == 320 {
		p.code = "not_launched"
		return p
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		if len(payload.Error) > 0 || p.appStatus < 0 {
			p.code = "key_or_auth"
		} else {
			p.code = "forbidden"
		}
		return p
	}
	if resp.StatusCode == http.StatusBadRequest && p.appStatus < 0 && p.launched == "-" {
		p.code = "key_or_auth"
		return p
	}
	if resp.StatusCode != http.StatusOK {
		p.code = "http_error"
		return p
	}
	switch {
	case p.launched == "t":
		p.code = "launched"
	case p.appStatus == 1 || p.appStatus == 20 || p.appStatus == 311:
		p.code = "validated"
	default:
		// 不把未知业务码当「未明确拒绝即可用」，防止 key 失效/新风控码造成假 √。
		p.code = "status_other"
	}
	return p
}

func spotifyAPIFail(p spotAPIProbe, code string, err error) spotAPIProbe {
	p.code = code
	p.err = err
	if p.bucket == "" {
		p.bucket = "none"
	}
	return p
}

func classifySpotifyAPIFinalURL(resp *http.Response) string {
	if resp.Request == nil {
		return "ok"
	}
	u := resp.Request.URL
	if u == nil || !strings.EqualFold(u.Scheme, "https") || u.User != nil {
		return "foreign_redirect"
	}
	if port := u.Port(); port != "" && port != "443" {
		return "foreign_redirect"
	}
	if !strings.EqualFold(u.Hostname(), "spclient.wg.spotify.com") {
		return "foreign_redirect"
	}
	return "ok"
}

func probeSpotifyAccounts(ctx context.Context, cli *http.Client) spotAccProbe {
	p := spotAccProbe{code: "none"}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://accounts.spotify.com/status", nil)
	if err != nil {
		p.code = "neterr"
		p.err = err
		return p
	}
	req.Header.Set("User-Agent", defaultDesktopUA)
	req.Header.Set("Accept", "text/html,application/json;q=0.9,*/*;q=0.8")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	req.Header.Set("Accept-Encoding", "gzip, br")

	resp, err := cli.Do(req)
	if err != nil {
		if errors.Is(err, context.Canceled) && errors.Is(ctx.Err(), context.Canceled) {
			p.code = "skip"
		} else if isSpotTimeout(ctx, err) {
			p.code = "timeout"
		} else {
			p.code = "neterr"
		}
		p.err = err
		p.bucket = "none"
		return p
	}
	if resp.Request != nil && resp.Request.URL != nil {
		u := resp.Request.URL
		port := u.Port()
		if !strings.EqualFold(u.Scheme, "https") || u.User != nil || (port != "" && port != "443") || !strings.EqualFold(u.Hostname(), "accounts.spotify.com") {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4*1024))
			_ = resp.Body.Close()
			p.code, p.bucket = "foreign_redirect", "none"
			return p
		}
	}
	body, _, readErr := spotifyReadBody(resp, maxSpotifyAccBody)
	p.bucket = sizeBucket(len(body))
	lower := strings.ToLower(string(body))
	if spotifyWAFChallenge(lower) || strings.Contains(lower, "/recaptcha/fraud") {
		p.code = "challenge"
		return p
	}
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusTooManyRequests:
		p.code = "rate_limited"
		return p
	case http.StatusForbidden:
		p.code = "forbidden"
		return p
	default:
		p.code = "http_error"
		return p
	}
	if readErr != nil {
		if errors.Is(readErr, context.Canceled) && errors.Is(ctx.Err(), context.Canceled) {
			p.code = "skip"
		} else if isSpotTimeout(ctx, readErr) {
			p.code = "timeout"
		} else {
			p.code = "neterr"
		}
		p.err = readErr
		return p
	}
	cc, state := parseSpotifyAccountsGeo(body)
	p.cc = cc
	p.code = state
	return p
}

func parseSpotifyAccountsGeo(body []byte) (cc, state string) {
	var raw string
	found := false
	for _, m := range reSpotBootstrapAttr.FindAllSubmatch(body, 4) {
		attr := m[1]
		if len(attr) == 0 {
			attr = m[2]
		}
		decoded := html.UnescapeString(string(attr))
		var boot struct {
			Geo string `json:"geoLocationCountryCode"`
		}
		if json.Unmarshal([]byte(decoded), &boot) == nil && boot.Geo != "" {
			raw = boot.Geo
			found = true
			break
		}
	}
	if !found {
		trimmed := bytes.TrimSpace(body)
		if len(trimmed) > 0 && trimmed[0] == '{' {
			var top struct {
				Geo string `json:"geoLocationCountryCode"`
			}
			if json.Unmarshal(trimmed, &top) == nil && top.Geo != "" {
				raw = top.Geo
				found = true
			}
		}
	}
	if !found {
		return "", "no_geo"
	}
	cc = strings.ToUpper(strings.TrimSpace(raw))
	if !validISOAlpha2(cc) {
		return "", "invalid"
	}
	return cc, "ok"
}

// spotifyReadBody 读取响应体，最多 maxBytes 字节。
// truncated 表示「读满上限但流还没结束」——此时页面正文是不完整的，
// 依赖「找不到某段文案」得出的结论（例如「没有地区拒绝提示」）必须降级为不确定，
// 否则被截断的页会被误判成「已解锁」。
func spotifyReadBody(resp *http.Response, maxBytes int) (body []byte, truncated bool, err error) {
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
	buf := make([]byte, 0, min(maxBytes, 16*1024))
	chunk := make([]byte, 16*1024)
	for len(buf) < maxBytes {
		n, err := reader.Read(chunk[:min(len(chunk), maxBytes-len(buf))])
		if n > 0 {
			buf = append(buf, chunk[:n]...)
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return buf, false, nil
			}
			return buf, false, err
		}
	}
	return buf, true, nil
}

func isSpotTimeout(ctx context.Context, err error) bool {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func evaluateSpotify(ctx context.Context, web spotWebProbe, api spotAPIProbe, acc spotAccProbe) Result {
	webCC, webState := web.region()
	observed := firstNonEmpty(api.cc, acc.cc, webCC)
	attach := func(r Result) Result {
		if r.Region == "" {
			r.Region = observed
		}
		if r.PageRegion == "" {
			r.PageRegion = r.Region
		}
		if r.Evidence == "" {
			r.Evidence = "Spotify 匿名证据不足"
		}
		r.Evidence += " [" + web.diagToken() + " " + api.diagToken() + " " + acc.diagToken() + "]"
		return r
	}
	uncertain := func(reason, summary string, cause error) Result {
		return attach(Result{
			Status:   StatusError,
			Reason:   reason,
			Err:      &spotifySummaryError{summary: summary, cause: cause},
			Evidence: summary,
		})
	}
	locked := func(evidence string) Result {
		r := Result{Status: StatusLocked, Region: observed, Reason: "region_blocked", Evidence: evidence}
		return attach(r)
	}
	unlocked := func(cc, note, reason, src, evidence string) Result {
		return attach(Result{
			Status:       StatusUnlocked,
			Region:       cc,
			Note:         note,
			Reason:       reason,
			RegionSource: src,
			Evidence:     evidence,
		})
	}

	// 父 context 已取消/超时且无任何确定结论：透传底层 *url.Error 包装的 ctx 错误，
	// 使 Outcome / UncertainCategory / isTransientNetError 经 Unwrap 看到 Canceled / DeadlineExceeded。
	if ctx.Err() != nil && !apiOKPre(api) {
		cause := firstErr(api.err, web.err, acc.err, ctx.Err())
		if errors.Is(ctx.Err(), context.Canceled) && errors.Is(cause, context.Canceled) {
			return uncertain("request_error", "Spotify 检测已取消", cause)
		}
		if errors.Is(cause, context.DeadlineExceeded) {
			return uncertain("timeout", "Spotify 请求超时", cause)
		}
	}

	// 1) 明确地区阻断：api 的 is_country_launched=false / status 120 / 320。
	if api.code == "not_launched" {
		return locked("Spotify 注册校验接口明确返回国家未上线或区域阻断（is_country_launched=false 或 status 120/320）")
	}

	// 2) 内部与跨源地区冲突。
	if webState == "conflict" {
		return uncertain("region_conflict", "Spotify 同次网页路径市场与市场 Cookie 不一致", nil)
	}
	if api.ccState == "ok" && acc.code == "ok" && api.cc != acc.cc {
		return uncertain("region_conflict", "Spotify 注册校验国家与 Accounts 边缘国家不一致", nil)
	}
	apiOK := api.code == "launched" || api.code == "validated"

	// 3) /why-not-available/（含 /int/why-not-available/）或可见国家不可用文案：单源不直接判 ×。
	if web.code == "why_not_available" || web.blockedCopy {
		if apiOK && api.ccState == "ok" && api.cc != "CN" && api.cc != "RU" {
			if acc.code != "ok" || acc.cc == api.cc {
				if ((webState == "both" || webState == "route" || webState == "cookie") && webCC == api.cc) || webState == "nonstd" || webState == "-" {
					src := "spotify_signup_api"
					if acc.code == "ok" {
						src += "+accounts"
					}
					return unlocked(api.cc, "网页异常", "spotify_web_anomaly", src,
						"Spotify 网页落入 why-not-available，但只读注册校验支持该访问国且 Accounts 不冲突（已上线市场存在网页误跳）")
				}
				return uncertain("region_conflict", "Spotify 网页市场与注册校验国家不一致", nil)
			}
		}
		cnCandidate := firstNonEmpty(api.cc, acc.cc, webCC)
		corroboratedCN := (cnCandidate == "CN" || cnCandidate == "RU") &&
			((acc.code == "ok" && acc.cc == cnCandidate) ||
				(api.ccState == "ok" && api.cc == cnCandidate && webCC == cnCandidate && (webState == "both" || webState == "route" || webState == "cookie")))
		if corroboratedCN && !(apiOK && api.launched == "t") {
			return locked("Spotify 网页声明当前国家不可用，且独立访问国证据印证未上线/暂停服务市场 " + cnCandidate)
		}
		return uncertain("suspect_region", "Spotify 网页返回 why-not-available，缺少独立未上线印证（已上线市场亦曾误跳）", nil)
	}

	// 4) 网页正文被截断：被裁掉的尾部可能正是地区拒绝文案或身份标志。
	// 此时即便注册校验给了正向国家，也不能放行——「页面没读完」不等于「可用」。
	if web.truncated && web.code == "ok" && !web.blockedCopy {
		return uncertain("spotify_truncated", "Spotify 网页超过读取上限被截断，无法确认注册可用性", firstErr(web.err))
	}

	// 5) 注册校验给出正向结论。
	if apiOK {
		cand := firstNonEmpty(api.cc, acc.cc, webCC)
		if api.ccState == "invalid" {
			return uncertain("invalid_region", "Spotify 注册校验返回非严格 ISO-2 国家码", nil)
		}
		if cand == "" {
			if webState == "ambig" {
				return uncertain("region_ambiguous", "Spotify 网页市场段含歧义国家/语言组合且缺少独立印证", nil)
			}
			if acc.code == "invalid" {
				return uncertain("invalid_region", "Spotify Accounts geoLocationCountryCode 非严格 ISO-2", nil)
			}
			return uncertain("no_region", "Spotify 注册校验可达但缺少有效访问者国家", nil)
		}
		if (cand == "CN" || cand == "RU") && api.launched != "t" {
			return uncertain("suspect_region", "Spotify 校验国家为 "+cand+" 且未显式确认 is_country_launched=true", nil)
		}
		if (webState == "route" || webState == "cookie" || webState == "both") && webCC != cand {
			return uncertain("region_conflict", "Spotify 网页市场与注册/Accounts 访问国不一致", nil)
		}
		src := "spotify_signup_api"
		if api.ccState != "ok" {
			if acc.code == "ok" && acc.cc == cand {
				src = "spotify_accounts+api"
			} else {
				src = "spotify_web_market+api"
			}
		} else {
			if acc.code == "ok" && acc.cc == cand {
				src += "+accounts"
			}
			if (webState == "route" || webState == "cookie" || webState == "both") && webCC == cand {
				src += "+web"
			}
		}
		return unlocked(cand, "", "spotify_signup_ok", src,
			"Spotify 只读注册校验可达且未判未上线，访问国来自平台响应（未验证账号资料国、支付与当地目录）")
	}

	// 5) api 未给结论：无挑战/阻断页时，允许 web 市场 + acc（或同次 web 双信号）保守降级为「注册未核实」。
	if web.code == "recaptcha" || web.code == "challenge" || api.code == "challenge" || acc.code == "challenge" {
		return uncertain("challenge", "Spotify 返回 reCAPTCHA/反欺诈或边缘挑战，注册可用性未确认", firstErr(api.err, web.err, acc.err))
	}
	if web.code == "ok" && (webState == "route" || webState == "cookie" || webState == "both") && webCC != "" {
		if acc.code == "ok" && acc.cc == webCC && webCC != "CN" && webCC != "RU" {
			return unlocked(webCC, "注册未核实", "spotify_signup_unverified", "spotify_web_market+accounts",
				"Spotify 网页市场与 Accounts 边缘国家一致，但注册校验端点未给出结论（key/风控/传输）")
		}
		if acc.code != "ok" && webState == "both" && web.identity == "full" && !web.truncated && webCC != "CN" && webCC != "RU" &&
			(acc.code == "skip" || acc.code == "no_geo" || acc.code == "neterr" || acc.code == "timeout") {
			return unlocked(webCC, "注册未核实", "spotify_signup_unverified", "spotify_web_market",
				"Spotify 完整网页的路径市场与市场 Cookie 一致，Accounts 与注册校验端点未就绪")
		}
	}

	// 6) 错误优先级：限流/模糊 403/外跳/HTTP/超时/传输/key 与未知业务码。
	switch {
	case api.code == "rate_limited" || web.code == "rate_limited" || acc.code == "rate_limited":
		return uncertain("rate_limited", "Spotify 返回 HTTP 429，无法确认注册可用性", firstErr(api.err, web.err, acc.err))
	case api.code == "forbidden" || web.code == "forbidden" || acc.code == "forbidden" || web.code == "login_redirect":
		return uncertain("forbidden_ambiguous", "Spotify 返回无国家结论的 403 或登录跳转，不直接判锁区", firstErr(api.err, web.err, acc.err))
	case api.code == "foreign_redirect" || web.code == "foreign_redirect" || acc.code == "foreign_redirect":
		return uncertain("foreign_redirect", "Spotify 重定向到非受信主机或降级连接", firstErr(api.err, web.err, acc.err))
	case api.code == "http_error" || web.code == "http_error" || acc.code == "http_error":
		st := firstPositiveInt(api.httpStatus, web.status)
		return uncertain("http_error", fmt.Sprintf("Spotify HTTP %d，无法确认可用性", st), firstErr(api.err, web.err, acc.err))
	case api.code == "timeout" || web.code == "timeout":
		cause := firstErr(api.err, web.err)
		if cause == nil {
			cause = context.DeadlineExceeded
		}
		return uncertain("timeout", "Spotify 请求超时", cause)
	case api.code == "neterr" && web.code == "neterr":
		return uncertain("request_error", "Spotify 注册校验与网页请求均传输失败", firstErr(api.err, web.err))
	case api.code == "neterr":
		return uncertain("request_error", "Spotify 注册校验传输失败且网页证据不足", firstErr(api.err, web.err))
	case api.code == "key_or_auth":
		return uncertain("insufficient_evidence", "Spotify 公开校验 key/鉴权未被接受，且网页与 Accounts 旁证不足", nil)
	case api.code == "status_other":
		return uncertain("insufficient_evidence", "Spotify 注册校验返回未知业务状态，不把未明确拒绝当作可用", nil)
	case api.code == "invalid_json":
		return uncertain("insufficient_evidence", "Spotify 注册校验响应非有效 JSON 对象", nil)
	default:
		return uncertain("insufficient_evidence", "Spotify 缺少可印证的访问者国家与注册可用性证据", firstErr(api.err, web.err))
	}
}

func apiOKPre(api spotAPIProbe) bool {
	return api.code == "not_launched" || api.code == "launched" || api.code == "validated"
}

func firstErr(errs ...error) error {
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}

func firstPositiveInt(vals ...int) int {
	for _, v := range vals {
		if v > 0 {
			return v
		}
	}
	return 0
}
