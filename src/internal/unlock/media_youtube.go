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

// YouTube 列口径（匿名网络侧证据，不代表账号登录、Payments 资料国或实际播放）：
//   - √ <CC>：受信 www.youtube.com/premium 页面身份成立且提供 YouTube Premium，
//     主地区来自 ytcfg.set / INNERTUBE_CONTEXT_GL / INNERTUBE_CONTEXT.client.gl（多值不冲突），
//     并与同节点 www.youtube.com/sw.js_data（若已就绪）一致；必要情形用 policies.google.com 印证。
//   - √(无会员) <CC>：YouTube 页面可达、非 CN 地区成立，但页面明确声明 Premium 在本国/本地区不可用
//     （如 RU）：免费含广告 YouTube 可达不等于提供 Premium。
//   - √(会员未核实) <CC>：YouTube 页面可达，但明确提示 couldn't verify your country（或完整页面
//     既无报价也无不可用横幅），且非 CN 地区获 sw.js_data 或 Google policies 独立印证。
//   - ×：CN 绑定证据（GL=CN、页内 www.google.cn 标记或跳 www.google.cn）获 sw=CN / Google policies=CN /
//     落地国=CN 印证；单一 CN 信号未印证保持 -(suspect_region)，不直接判 × 也绝不判 √(无会员)。
//   - -：/sorry/ 或 reCAPTCHA（bot_detected）、consent.youtube.com（consent_redirect）、429/403/HTTP/
//     外跳/传输失败、多值或双端冲突。sw.js_data 只作轻量地区/存活性旁证，不能在 /premium 被风控或
//     失败时单独记 √。
//
// 隐私与反伪造：
//   - 不再硬编码旧 YSC / CONSENT=YES+20220301 / GPS=1，也不抄带内嵌 DE 国家的 VISITOR_PRIVACY_METADATA；
//     仅发送无国家绑定的 SOCS=CAI; PREF=hl=en，并配合进程内 CookieJar 接收服务端自然下发的 Cookie。
//   - sw.js_data 会回显客户端公网 IP 与 GFE/JA3 串：只在校验 ["yt.sw.adr", ...] 结构后读取
//     [0][2][0][0][1..2] 的严格 ISO-2；[1] 与 [2] 冲突记 ambig；原始体、IP 与 GFE 串绝不写入证据或日志。

const (
	maxYouTubePremiumBytes = 1200 * 1024
	minYouTubePremiumScan  = 256 * 1024 // <head> 后仍覆盖正文中较晚出现的 Premium 不可用/国家未核实横幅
	youTubeStreamChunk     = 32 * 1024
	maxYouTubeSWBytes      = 64 * 1024 // 正常约 2.6KB
	youTubeSWGrace         = 900 * time.Millisecond
	youTubeSWFastWait      = 150 * time.Millisecond // 健康 /premium 已确证时的短双端核对窗口，之后取消记 skip
)

var (
	reYTTitle          = regexp.MustCompile(`(?is)<title\b[^>]*>(.*?)</title\s*>`)
	reYTHTMLEnd        = regexp.MustCompile(`(?is)</html\s*>`)
	reYTcfgSet         = regexp.MustCompile(`ytcfg\.set\s*\(`)
	reYTPrimaryRaw     = regexp.MustCompile(`"INNERTUBE_CONTEXT_GL"\s*:\s*("(?:[^"\\]|\\.)*"|[^,}\]\s]+)`)
	reYTClientGL       = regexp.MustCompile(`"INNERTUBE_CONTEXT"\s*:\s*\{[^{}]{0,1000}"client"\s*:\s*\{[^{}]{0,500}"gl"\s*:\s*("(?:[^"\\]|\\.)*")`)
	reYTContentRegion  = regexp.MustCompile(`"contentRegion"\s*:\s*("(?:[^"\\]|\\.)*")`)
	reYTCountryCodeEl  = regexp.MustCompile(`(?i)id=["']country-code["'][^>]*>\s*([A-Za-z]{2})\s*<`)
	reYTNoPremium      = regexp.MustCompile(`(?i)\b(?:youtube[[:space:]]+)?premium[^.<>\n]{0,48}\b(?:is[[:space:]]+not[[:space:]]+available|isn't[[:space:]]+available|isnt[[:space:]]+available|is[[:space:]]+unavailable)[[:space:]]+in[[:space:]]+your[[:space:]]+(?:country|region|area)\b`)
	reYTCountryUnver   = regexp.MustCompile(`(?i)\b(?:couldn't|couldnt|could[[:space:]]+not|unable[[:space:]]+to|failed[[:space:]]+to)[[:space:]]+verify[[:space:]]+your[[:space:]]+country\b`)
	reYTOfferNotAvail  = regexp.MustCompile(`(?i)\bthis[[:space:]]+offer[[:space:]]+is[[:space:]]+not[[:space:]]+available\b`)
	reYTJSONNoticeBox  = regexp.MustCompile(`(?i)"(?:alerts|alertRenderer|messageRenderer|errorScreenRenderer|unlimitedUnavailableRenderer|ypcUnavailableRenderer)"\s*:`)
	reYTMetaURL        = regexp.MustCompile(`(?is)<(?:link|meta)\b[^>]*>`)
	reYTAttr           = regexp.MustCompile(`(?is)([a-z:-]+)\s*=\s*(?:"([^"]*)"|'([^']*)')`)
	reYTScriptBlock    = regexp.MustCompile(`(?is)<script\b[^>]*>.*?</script\s*>|<style\b[^>]*>.*?</style\s*>|<!--.*?-->`)
	reYTUnclosedScript = regexp.MustCompile(`(?is)<script\b[^>]*>[^<]*$`)
	reYTTags           = regexp.MustCompile(`(?s)<[^>]*>`)
	reYTSpaces         = regexp.MustCompile(`[\t\r\n ]+`)
)

type ytRegionScan struct {
	region      string
	matches     int
	distinct    int
	invalidSeen bool
	secRegion   string
	secState    string // ok / ambig / invalid / -
}

type ytPremProbe struct {
	code        string // parsed / bot_detected / consent_redirect / signin_redirect / challenge / forbidden / rate_limited / http_error / foreign_redirect / neterr / timeout / google_cn
	status      int
	identity    string // full / partial / none
	offer       string // yes / no_prem / unverified / none
	cnHint      bool
	scan        ytRegionScan
	redirectGL  string // consent.youtube.com 的 gl（仅诊断，不作解锁地区）
	bytesBucket string
	err         error
}

func (p ytPremProbe) diagToken() string {
	bucket := p.bytesBucket
	if bucket == "" {
		bucket = "none"
	}
	if p.code != "parsed" && p.code != "" {
		return fmt.Sprintf("prem:%s.%s", p.code, bucket)
	}
	identity, offer := p.identity, p.offer
	if identity == "" {
		identity = "none"
	}
	if offer == "" {
		offer = "none"
	}
	sec := p.scan.secState
	if sec == "ok" {
		sec = ytCodeOrDash(p.scan.secRegion)
	} else if sec == "" {
		sec = "-"
	}
	cn := 0
	if p.cnHint {
		cn = 1
	}
	return fmt.Sprintf("prem:%s/%s/%s.m%d.d%d.%s.cn%d.%s",
		identity, offer, ytCodeOrDash(p.scan.region), min(p.scan.matches, 9), min(p.scan.distinct, 9), sec, cn, bucket)
}

type ytSWProbe struct {
	state       string // ok / ambig / invalid / html / oversize / empty / http / neterr / skip
	region      string
	bytesBucket string
}

func (s ytSWProbe) diagToken() string {
	st := s.state
	if st == "" {
		st = "skip"
	}
	bucket := s.bytesBucket
	if bucket == "" {
		bucket = "none"
	}
	return fmt.Sprintf("sw:%s.%s.%s", st, ytCodeOrDash(s.region), bucket)
}

type ytCrossSignals struct {
	checked bool
	land    string
	gpol    string // ISO-2 / ambig / err / skip
	gdist   int
}

func (x ytCrossSignals) token() string {
	g := x.gpol
	if g == "" {
		if x.checked {
			g = "err"
		} else {
			g = "skip"
		}
	}
	return fmt.Sprintf("cross:land=%s.gpol=%s.d%d", ytCodeOrDash(x.land), g, min(x.gdist, 9))
}

func ytCodeOrDash(cc string) string {
	if validISOAlpha2(cc) {
		return strings.ToUpper(cc)
	}
	return "-"
}

type youTubeSummaryError struct {
	summary string
	cause   error
}

func (e *youTubeSummaryError) Error() string { return e.summary }
func (e *youTubeSummaryError) Unwrap() error { return e.cause }

func detectYouTube(ctx context.Context, env *SharedEnv) Result {
	cli := env.NewBrowserClient(5)
	if jar, err := cookiejar.New(nil); err == nil {
		cli.Jar = jar
	}

	workCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	swCh := make(chan ytSWProbe, 1)
	goSafeSend(swCh, ytSWProbe{}, func() ytSWProbe { return probeYouTubeSW(workCtx, cli) })

	prem := probeYouTubePremium(workCtx, cli)

	var sw ytSWProbe
	select {
	case sw = <-swCh:
	default:
		if youTubeNeedsSW(prem, env) {
			timer := time.NewTimer(youTubeSWGrace)
			select {
			case sw = <-swCh:
				timer.Stop()
			case <-timer.C:
				cancel()
				sw = <-swCh
			case <-workCtx.Done():
				timer.Stop()
				sw = <-swCh
			}
		} else if prem.code == "parsed" && prem.identity == "full" && (prem.offer == "yes" || prem.offer == "no_prem") && prem.scan.distinct == 1 && prem.scan.region != "" && prem.scan.region != "CN" && workCtx.Err() == nil {
			// 健康确证页给已在途的轻量 sw 最多 150ms 快等窗口做双端核对；未就绪即取消记 skip。
			timer := time.NewTimer(youTubeSWFastWait)
			select {
			case sw = <-swCh:
				timer.Stop()
			case <-timer.C:
				cancel()
				sw = <-swCh
			case <-workCtx.Done():
				timer.Stop()
				sw = <-swCh
			}
		} else {
			// 不可由 sw 扭转的失败：立即取消挂起的 sw，不拖慢错误返回。
			cancel()
			sw = <-swCh
		}
	}
	return evaluateYouTube(ctx, env, prem, sw)
}

func youTubeNeedsSW(p ytPremProbe, env *SharedEnv) bool {
	if p.code == "google_cn" {
		return true
	}
	if p.code != "parsed" || p.identity == "none" {
		return false
	}
	if p.scan.distinct > 1 || p.scan.region == "CN" || p.cnHint {
		return true
	}
	if p.scan.region == "" || p.identity != "full" || p.offer == "unverified" || p.offer == "none" {
		return true
	}
	land := ""
	if env != nil {
		land = strings.ToUpper(strings.TrimSpace(env.LandingCountry))
	}
	return land == "CN" && p.scan.region != "CN"
}

func probeYouTubeSW(ctx context.Context, cli *http.Client) ytSWProbe {
	const capPlusOne = maxYouTubeSWBytes + 1
	headers := map[string]string{
		"Accept":          "application/json,*/*;q=0.8",
		"Accept-Language": "en-US,en;q=0.9",
		"Cookie":          "SOCS=CAI",
		"Referer":         "https://www.youtube.com/sw.js",
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://www.youtube.com/sw.js_data", nil)
	if err != nil {
		return ytSWProbe{state: "neterr", bytesBucket: "none"}
	}
	req.Header.Set("User-Agent", defaultDesktopUA)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := cli.Do(req)
	if err != nil {
		if errors.Is(err, context.Canceled) && errors.Is(ctx.Err(), context.Canceled) {
			return ytSWProbe{state: "skip", bytesBucket: "none"}
		}
		return ytSWProbe{state: "neterr", bytesBucket: "none"}
	}
	defer resp.Body.Close()
	if resp.Request != nil && resp.Request.URL != nil {
		host := strings.ToLower(resp.Request.URL.Hostname())
		if host != "www.youtube.com" && host != "youtube.com" {
			return ytSWProbe{state: "http", bytesBucket: "none"}
		}
	}
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4*1024))
		return ytSWProbe{state: "http", bytesBucket: "none"}
	}
	var reader io.Reader = resp.Body
	switch strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Encoding"))) {
	case "gzip":
		gz, gzErr := gzip.NewReader(resp.Body)
		if gzErr != nil {
			return ytSWProbe{state: "invalid", bytesBucket: "none"}
		}
		defer gz.Close()
		reader = gz
	case "br":
		reader = brotli.NewReader(resp.Body)
	}

	var buf []byte
	chunk := make([]byte, 8*1024)
	for len(buf) < capPlusOne {
		limit := min(len(chunk), capPlusOne-len(buf))
		n, readErr := reader.Read(chunk[:limit])
		if n > 0 {
			buf = append(buf, chunk[:n]...)
			trimmed := bytes.TrimLeft(buf, " \t\r\n")
			if len(trimmed) > 0 && trimmed[0] == '<' {
				// HTML（如测试桩或同意页）立即停读，不等到 64KB 或 EOF。
				return ytSWProbe{state: "html", bytesBucket: sizeBucket(len(buf))}
			}
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				break
			}
			if errors.Is(readErr, context.Canceled) && errors.Is(ctx.Err(), context.Canceled) {
				return ytSWProbe{state: "skip", bytesBucket: sizeBucket(len(buf))}
			}
			return ytSWProbe{state: "neterr", bytesBucket: sizeBucket(len(buf))}
		}
	}
	reg, state := parseYouTubeSWRegion(buf)
	return ytSWProbe{state: state, region: reg, bytesBucket: sizeBucket(len(buf))}
}

// parseYouTubeSWRegion 只读取 yt.sw.adr 内 [0][2][0][0][1..2]，绝不接触或回传 [3]（客户端 IP）及 GFE 串。
func parseYouTubeSWRegion(body []byte) (region, state string) {
	if len(body) == 0 {
		return "", "empty"
	}
	if len(body) > maxYouTubeSWBytes {
		return "", "oversize"
	}
	b := bytes.TrimLeft(body, " \t\r\n")
	if bytes.HasPrefix(b, []byte(")]}'")) {
		b = bytes.TrimLeft(b[4:], " \t\r\n")
	}
	b = bytes.TrimPrefix(b, []byte(","))
	if len(b) == 0 {
		return "", "empty"
	}
	if b[0] == '<' {
		return "", "html"
	}
	if b[0] != '[' {
		return "", "invalid"
	}
	var root []json.RawMessage
	if err := json.Unmarshal(b, &root); err != nil || len(root) == 0 {
		return "", "invalid"
	}
	var rec []json.RawMessage
	if json.Unmarshal(root[0], &rec) != nil || len(rec) < 3 {
		return "", "invalid"
	}
	var tag string
	if json.Unmarshal(rec[0], &tag) != nil || tag != "yt.sw.adr" {
		return "", "invalid"
	}
	var l2 []json.RawMessage
	var l3 []json.RawMessage
	var inner []json.RawMessage
	if json.Unmarshal(rec[2], &l2) != nil || len(l2) == 0 ||
		json.Unmarshal(l2[0], &l3) != nil || len(l3) == 0 ||
		json.Unmarshal(l3[0], &inner) != nil || len(inner) < 2 {
		return "", "invalid"
	}
	readStr := func(raw json.RawMessage) (string, bool) {
		t := bytes.TrimSpace(raw)
		if len(t) == 0 || bytes.Equal(t, []byte("null")) {
			return "", true
		}
		var s string
		if json.Unmarshal(t, &s) != nil {
			return "", false
		}
		return strings.ToUpper(strings.TrimSpace(s)), true
	}
	s1, ok1 := readStr(inner[1])
	if !ok1 {
		return "", "invalid"
	}
	s2 := ""
	if len(inner) > 2 {
		var ok2 bool
		s2, ok2 = readStr(inner[2])
		if !ok2 {
			return "", "invalid"
		}
	}
	switch {
	case s1 == "" && s2 == "":
		return "", "invalid"
	case s1 != "" && s2 != "":
		if !validISOAlpha2(s1) || !validISOAlpha2(s2) {
			return "", "invalid"
		}
		if s1 != s2 {
			return "", "ambig"
		}
		return s1, "ok"
	default:
		cc := s1
		if cc == "" {
			cc = s2
		}
		if !validISOAlpha2(cc) {
			return "", "invalid"
		}
		return cc, "ok"
	}
}

func probeYouTubePremium(ctx context.Context, cli *http.Client) ytPremProbe {
	p := ytPremProbe{code: "parsed", identity: "none", offer: "none", scan: ytRegionScan{secState: "-"}}
	headers := map[string]string{
		"Accept":                    "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
		"Accept-Language":           "en-US,en;q=0.9",
		"Accept-Encoding":           "gzip, br",
		"Cookie":                    "SOCS=CAI; PREF=hl=en",
		"Sec-Fetch-Dest":            "document",
		"Sec-Fetch-Mode":            "navigate",
		"Sec-Fetch-Site":            "none",
		"Sec-Fetch-User":            "?1",
		"Upgrade-Insecure-Requests": "1",
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://www.youtube.com/premium?hl=en", nil)
	if err != nil {
		p.code, p.err, p.bytesBucket = "neterr", err, "none"
		return p
	}
	req.Header.Set("User-Agent", defaultDesktopUA)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := cli.Do(req)
	if err != nil {
		p.err = err
		p.code = "neterr"
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) || isYouTubeNetTimeout(err) {
			p.code = "timeout"
		}
		p.bytesBucket = "none"
		return p
	}
	defer resp.Body.Close()
	p.status = resp.StatusCode

	var finalReqURL *url.URL
	if resp.Request != nil {
		finalReqURL = resp.Request.URL
	}
	finalKind, redirectGL := classifyYouTubeFinalURL(finalReqURL)
	p.redirectGL = redirectGL

	var reader io.Reader = resp.Body
	switch strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Encoding"))) {
	case "gzip":
		gz, gzErr := gzip.NewReader(resp.Body)
		if gzErr != nil {
			p.code, p.err, p.bytesBucket = "neterr", gzErr, "none"
			return p
		}
		defer gz.Close()
		reader = gz
	case "br":
		reader = brotli.NewReader(resp.Body)
	}

	maxRead := maxYouTubePremiumBytes
	if resp.StatusCode != http.StatusOK || finalKind != "ok" {
		maxRead = 64 * 1024
	}
	var buf []byte
	var readErr error
	chunk := make([]byte, youTubeStreamChunk)
	for len(buf) < maxRead {
		limit := min(len(chunk), maxRead-len(buf))
		n, rerr := reader.Read(chunk[:limit])
		if n > 0 {
			buf = append(buf, chunk[:n]...)
			if resp.StatusCode == http.StatusOK && finalKind == "ok" && youTubeStopPrematurelySafe(buf) {
				break
			}
		}
		if rerr != nil {
			if !errors.Is(rerr, io.EOF) {
				readErr = rerr
			}
			break
		}
	}
	p.bytesBucket = sizeBucket(len(buf))
	bodyStr := string(buf)
	normLower := normalizeYouTubeText(bodyStr)

	if finalKind == "sorry" || youTubeSorryOrCaptcha(normLower) {
		p.code = "bot_detected"
		return p
	}
	if youTubeWAFChallenge(normLower) {
		p.code = "challenge"
		return p
	}
	switch finalKind {
	case "consent":
		p.code = "consent_redirect"
		return p
	case "signin":
		p.code = "signin_redirect"
		return p
	case "google_cn":
		p.code = "google_cn"
		return p
	case "foreign":
		p.code = "foreign_redirect"
		return p
	}
	if resp.StatusCode == http.StatusTooManyRequests {
		p.code = "rate_limited"
		return p
	}
	if resp.StatusCode == http.StatusForbidden {
		p.code = "forbidden"
		return p
	}
	if resp.StatusCode != http.StatusOK {
		p.code = "http_error"
		return p
	}

	p.scan = scanYouTubePremiumRegions(buf)
	p.identity, p.offer, p.cnHint = classifyYouTubePremiumPage(bodyStr, normLower)
	if readErr != nil {
		// 已确证的挑战/无会员/国家未核实/CN 标记不被对端提前断流抹掉；正向报价缺完整读取则保留可重试错误。
		conclusiveDespiteCut := p.identity != "none" && (p.offer == "no_prem" || p.offer == "unverified" || p.cnHint || reYTHTMLEnd.Match(buf))
		if !conclusiveDespiteCut {
			p.err = readErr
			if errors.Is(readErr, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) || isYouTubeNetTimeout(readErr) {
				p.code = "timeout"
			} else {
				p.code = "neterr"
			}
		}
	}
	return p
}

func isYouTubeNetTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func normalizeYouTubeText(s string) string {
	l := strings.ToLower(s)
	l = strings.ReplaceAll(l, "’", "'")
	l = strings.ReplaceAll(l, "&#x27;", "'")
	l = strings.ReplaceAll(l, "&#39;", "'")
	return l
}

func classifyYouTubeFinalURL(u *url.URL) (kind, gl string) {
	if u == nil || !strings.EqualFold(u.Scheme, "https") || u.User != nil {
		return "foreign", ""
	}
	if port := u.Port(); port != "" && port != "443" {
		return "foreign", ""
	}
	host := strings.ToLower(u.Hostname())
	path := strings.ToLower(u.Path)
	switch host {
	case "www.youtube.com", "youtube.com":
		if path == "/sorry" || strings.HasPrefix(path, "/sorry/") {
			return "sorry", ""
		}
		return "ok", ""
	case "consent.youtube.com":
		cc := strings.ToUpper(strings.TrimSpace(u.Query().Get("gl")))
		if !validISOAlpha2(cc) {
			cc = ""
		}
		return "consent", cc
	case "accounts.google.com":
		return "signin", ""
	case "www.google.com":
		if path == "/sorry" || strings.HasPrefix(path, "/sorry/") {
			return "sorry", ""
		}
		return "foreign", ""
	case "www.google.cn":
		return "google_cn", ""
	default:
		return "foreign", ""
	}
}

func youTubeSorryOrCaptcha(lower string) bool {
	return strings.Contains(lower, "our systems have detected unusual traffic") ||
		strings.Contains(lower, "unusual traffic from your computer network") ||
		strings.Contains(lower, `id="captcha-form"`) || strings.Contains(lower, `id='captcha-form'`) ||
		strings.Contains(lower, "/sorry/index?") || strings.Contains(lower, "g-recaptcha") && strings.Contains(lower, "unusual traffic")
}

func youTubeWAFChallenge(lower string) bool {
	if strings.Contains(lower, "cf_chl") || strings.Contains(lower, "verify to continue") {
		return true
	}
	if m := reYTTitle.FindStringSubmatch(lower); len(m) > 1 {
		t := strings.TrimSpace(m[1])
		return t == "just a moment..." || t == "access denied"
	}
	return strings.HasPrefix(strings.TrimSpace(lower), "just a moment...")
}

func youTubeHasMarker(s string) bool {
	return strings.Contains(s, "ytInitialData") || strings.Contains(s, "ytcfg.set") ||
		strings.Contains(s, `"INNERTUBE_CONTEXT"`) || strings.Contains(s, `"INNERTUBE_CONTEXT_GL"`)
}

func youTubeStopPrematurelySafe(buf []byte) bool {
	from := max(0, len(buf)-1024)
	tail := normalizeYouTubeText(string(buf[from:]))
	if strings.Contains(tail, "cf_chl") || strings.Contains(tail, "unusual traffic") || reYTHTMLEnd.MatchString(tail) {
		return true
	}
	if !youTubeHasMarker(string(buf)) {
		return false
	}
	normLower := normalizeYouTubeText(string(buf))
	if strings.Contains(normLower, "www.google.cn") {
		return true
	}
	if (strings.Contains(normLower, "not available") || strings.Contains(normLower, "unavailable") ||
		strings.Contains(normLower, "verify your country") || len(buf) >= minYouTubePremiumScan) && !reYTUnclosedScript.Match(buf) {
		id, offer, cn := classifyYouTubePremiumPage(string(buf), normLower)
		if id != "none" && (offer == "no_prem" || offer == "unverified") {
			return true
		}
		if len(buf) >= minYouTubePremiumScan {
			sc := scanYouTubePremiumRegions(buf)
			if id == "full" && offer == "yes" && !cn && sc.distinct == 1 && sc.region != "" && sc.region != "CN" {
				return true
			}
		}
	}
	return false
}

// youTubeVisibleText 先屏蔽 script/style/注释（含被截断的未闭合 script），再去标签与折叠空白，
// 用于识别跨 <b>/<span> 拆分的真实横幅，同时避免把脚本常量或帮助 FAQ 当可见正文。
func youTubeVisibleText(s string) string {
	masked := reYTScriptBlock.ReplaceAllString(s, " ")
	masked = reYTUnclosedScript.ReplaceAllString(masked, " ")
	text := reYTTags.ReplaceAllString(masked, " ")
	text = html.UnescapeString(text)
	text = strings.ReplaceAll(text, "\u00a0", " ")
	text = reYTSpaces.ReplaceAllString(text, " ")
	return normalizeYouTubeText(strings.TrimSpace(text))
}

// youTubeMetaHasPremium 检查 <link rel=canonical> 与 <meta property/name=og:url|og:title|twitter:title>，
// 不依赖属性先后顺序。
func youTubeMetaHasPremium(s string) bool {
	for _, tag := range reYTMetaURL.FindAllString(s, 16) {
		attrs := map[string]string{}
		for _, m := range reYTAttr.FindAllStringSubmatch(tag, 8) {
			v := m[2]
			if v == "" {
				v = m[3]
			}
			attrs[strings.ToLower(m[1])] = strings.ToLower(html.UnescapeString(strings.TrimSpace(v)))
		}
		kind := attrs["property"]
		if kind == "" {
			kind = attrs["name"]
		}
		content := attrs["content"]
		href := attrs["href"]
		rel := attrs["rel"]
		if strings.Contains(rel, "canonical") && youTubeIsPremiumURL(href) {
			return true
		}
		if kind == "og:url" && youTubeIsPremiumURL(content) {
			return true
		}
		if (kind == "og:title" || kind == "twitter:title") && strings.Contains(content, "youtube premium") {
			return true
		}
	}
	return false
}

func youTubeIsPremiumURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	if host != "www.youtube.com" && host != "youtube.com" {
		return false
	}
	path := strings.TrimRight(strings.ToLower(u.Path), "/")
	return path == "/premium" || path == "/red"
}

// youTubeJSONNoticeWindows 只截取通知/错误 renderer 起始后的最多 2048 字节（最多 8 处）。
func youTubeJSONNoticeWindows(normLower string) string {
	locs := reYTJSONNoticeBox.FindAllStringIndex(normLower, 8)
	if len(locs) == 0 {
		return ""
	}
	var sb strings.Builder
	for _, loc := range locs {
		end := min(len(normLower), loc[1]+2048)
		sb.WriteByte(' ')
		sb.WriteString(normLower[loc[0]:end])
	}
	return sb.String()
}

func classifyYouTubePremiumPage(s, normLower string) (identity, offer string, cnHint bool) {
	hasCfg := strings.Contains(s, "ytcfg.set") || strings.Contains(s, `"INNERTUBE_CONTEXT_GL"`) || strings.Contains(s, `"INNERTUBE_CONTEXT"`)
	hasData := strings.Contains(s, "ytInitialData")
	if !hasCfg || !hasData {
		return "none", "none", false
	}
	unescaped := ""
	containsBoth := func(a, b string) bool {
		if strings.Contains(s, a) && strings.Contains(s, b) {
			return true
		}
		if unescaped == "" && strings.Contains(s, `\"`) {
			unescaped = strings.ReplaceAll(s, `\"`, `"`)
		}
		return unescaped != "" && strings.Contains(unescaped, a) && strings.Contains(unescaped, b)
	}

	titlePrem := false
	if m := reYTTitle.FindStringSubmatch(normLower); len(m) > 1 {
		titlePrem = strings.Contains(m[1], "youtube premium") || strings.Contains(m[1], "youtube red")
	}
	hasOfferRenderer := strings.Contains(s, "premiumPurchaseButtonRenderer") || strings.Contains(s, "unlimitedPageHeaderRenderer") ||
		strings.Contains(normLower, "<ytd-unlimited") || containsBoth(`"canonicalBaseUrl"`, `"/premium"`) ||
		containsBoth(`"canonicalBaseUrl"`, `"/red"`) || containsBoth(`"webCommandMetadata"`, `"url":"/premium"`) ||
		containsBoth(`"webCommandMetadata"`, `"url":"/red"`)
	strongPrem := titlePrem || hasOfferRenderer || youTubeMetaHasPremium(s)

	visible := youTubeVisibleText(s)
	visiblePrem := strings.Contains(visible, "youtube premium") || strings.Contains(visible, "youtube red")
	visibleNoPrem := reYTNoPremium.MatchString(visible)
	if strongPrem || (visiblePrem && visibleNoPrem) {
		identity = "full"
	} else if visiblePrem || strings.Contains(visible, "try it free") {
		identity = "partial"
	} else {
		// 仅脚本/侧边栏指南出现 SPunlimited 或 "YouTube Premium" 不构成 /premium 页面身份。
		return "none", "none", false
	}

	cnHint = strings.Contains(normLower, "www.google.cn")
	// 原始 JSON 只在强 /premium 身份下、且仅扫 alerts/alert/message/errorScreen 等通知容器的有界窗口，
	// 避免 ytInitialData.helpArticle / FAQ / 搜索建议中的同句帮助文案被当作不可用横幅。
	noticeBox := ""
	if strongPrem {
		noticeBox = youTubeJSONNoticeWindows(normLower)
	}
	noPrem := visibleNoPrem || reYTNoPremium.MatchString(noticeBox)
	countryUnver := reYTCountryUnver.MatchString(visible) || reYTCountryUnver.MatchString(noticeBox)
	offerUnver := strongPrem && (reYTOfferNotAvail.MatchString(visible) || reYTOfferNotAvail.MatchString(noticeBox))
	switch {
	case noPrem:
		offer = "no_prem"
	case countryUnver || offerUnver:
		offer = "unverified"
	case hasOfferRenderer || titlePrem ||
		strings.Contains(visible, "try it free") || strings.Contains(visible, "get youtube premium") ||
		strings.Contains(visible, "ad-free") ||
		(strongPrem && (strings.Contains(normLower, `"try it free"`) || strings.Contains(normLower, `"get youtube premium"`) || strings.Contains(normLower, "ad-free"))):
		offer = "yes"
	default:
		offer = "none"
	}
	return identity, offer, cnHint
}

func scanYouTubePremiumRegions(buf []byte) ytRegionScan {
	sc := ytRegionScan{secState: "-"}
	validSet := map[string]bool{}
	secSet := map[string]bool{}
	secInvalid := false

	addPrimary := func(raw string) {
		sc.matches++
		cc, state := parseYTCountryRaw(raw)
		switch state {
		case "ok":
			if !validSet[cc] {
				validSet[cc] = true
				sc.distinct++
			}
			sc.region = cc
		case "invalid":
			sc.invalidSeen = true
		}
	}
	addSecondary := func(raw string) {
		cc, state := parseYTCountryRaw(raw)
		switch state {
		case "ok":
			secSet[cc] = true
			sc.secRegion = cc
		case "invalid":
			secInvalid = true
		}
	}

	// 1) 完整 ytcfg.set({...}) 对象：顶层 GL / contentRegion 只在这里采信，避免全文裸 "GL" 误配。
	for _, loc := range reYTcfgSet.FindAllIndex(buf, 8) {
		rest := buf[loc[1]:]
		i := bytes.IndexByte(rest, '{')
		if i < 0 || i > 16 {
			continue
		}
		var cfg map[string]json.RawMessage
		if err := json.NewDecoder(bytes.NewReader(rest[i:])).Decode(&cfg); err != nil {
			continue
		}
		if raw, ok := cfg["GL"]; ok {
			addPrimary(string(raw))
		}
		if raw, ok := cfg["INNERTUBE_CONTEXT_GL"]; ok {
			addPrimary(string(raw))
		}
		if raw, ok := cfg["INNERTUBE_CONTEXT_CLIENT_GL"]; ok {
			addPrimary(string(raw))
		}
		if raw, ok := cfg["INNERTUBE_CONTEXT"]; ok {
			var inCtx struct {
				Client map[string]json.RawMessage `json:"client"`
			}
			if json.Unmarshal(raw, &inCtx) == nil {
				if glRaw, ok := inCtx.Client["gl"]; ok {
					addPrimary(string(glRaw))
				}
			}
		}
		if raw, ok := cfg["contentRegion"]; ok {
			addSecondary(string(raw))
		}
	}
	for _, m := range reYTPrimaryRaw.FindAllSubmatch(buf, 16) {
		addPrimary(string(m[1]))
	}
	for _, m := range reYTClientGL.FindAllSubmatch(buf, 16) {
		addPrimary(string(m[1]))
	}
	if sc.matches == 0 && bytes.Contains(buf, []byte(`\"INNERTUBE_CONTEXT`)) {
		unescaped := bytes.ReplaceAll(buf, []byte(`\"`), []byte(`"`))
		for _, m := range reYTPrimaryRaw.FindAllSubmatch(unescaped, 16) {
			addPrimary(string(m[1]))
		}
		for _, m := range reYTClientGL.FindAllSubmatch(unescaped, 16) {
			addPrimary(string(m[1]))
		}
	}
	if sc.distinct > 1 {
		// 多值时保留排序最小的有效码仅供诊断展示，判定层按 distinct>1 拒绝。
		sc.region = ""
		for cc := range validSet {
			if sc.region == "" || cc < sc.region {
				sc.region = cc
			}
		}
	}

	for _, m := range reYTContentRegion.FindAllSubmatch(buf, 8) {
		addSecondary(string(m[1]))
	}
	for _, m := range reYTCountryCodeEl.FindAllSubmatch(buf, 8) {
		addSecondary(`"` + string(m[1]) + `"`)
	}
	switch {
	case len(secSet) > 1:
		sc.secState = "ambig"
	case len(secSet) == 1:
		sc.secState = "ok"
	case secInvalid:
		sc.secState = "invalid"
	default:
		sc.secState = "-"
	}
	return sc
}

// parseYTCountryRaw：空串与 null 为占位忽略；非 JSON 字符串或非严格 ISO-2 记 invalid。
func parseYTCountryRaw(raw string) (cc, state string) {
	t := strings.TrimSpace(raw)
	if t == "" || t == "null" || t == `""` {
		return "", "empty"
	}
	var s string
	if err := json.Unmarshal([]byte(t), &s); err != nil {
		return "", "invalid"
	}
	cc = strings.ToUpper(strings.TrimSpace(s))
	if cc == "" {
		return "", "empty"
	}
	if !validISOAlpha2(cc) {
		return "", "invalid"
	}
	return cc, "ok"
}

func evaluateYouTube(ctx context.Context, env *SharedEnv, prem ytPremProbe, sw ytSWProbe) Result {
	land := ""
	if env != nil {
		land = strings.ToUpper(strings.TrimSpace(env.LandingCountry))
		if !validISOAlpha2(land) {
			land = ""
		}
	}
	cross := ytCrossSignals{land: land}
	observedRegion := firstNonEmpty(prem.scan.region, prem.redirectGL, sw.region)
	if observedRegion == "" && prem.scan.secState == "ok" {
		observedRegion = prem.scan.secRegion
	}
	attach := func(r Result) Result {
		if r.Region == "" {
			r.Region = observedRegion
		}
		if r.PageRegion == "" {
			r.PageRegion = r.Region
		}
		if r.Evidence == "" {
			r.Evidence = "YouTube 匿名页面证据不足"
		}
		r.Evidence += " [" + prem.diagToken() + " " + sw.diagToken() + " " + cross.token() + "]"
		return r
	}
	uncertain := func(reason, summary string, cause error) Result {
		return attach(Result{
			Status:   StatusError,
			Reason:   reason,
			Err:      &youTubeSummaryError{summary: summary, cause: cause},
			Evidence: summary,
		})
	}
	queryGoogle := func() string {
		cross.checked = true
		if ctx.Err() != nil || env == nil {
			cross.gpol = "err"
			return ""
		}
		ev, err := env.getGoogleCountryEvidence(ctx)
		if ev.distinct == 0 && err != nil {
			cross.gpol = "err"
			return ""
		}
		cross.gdist = ev.distinct
		switch {
		case ev.alpha2 != "":
			cross.gpol = ev.alpha2
			return ev.alpha2
		case ev.distinct > 1:
			cross.gpol = "ambig"
		default:
			cross.gpol = "err"
		}
		return ""
	}
	lockCN := func(src, evidence string) Result {
		corroborated := land == "CN" || (sw.state == "ok" && sw.region == "CN")
		gp := ""
		if !corroborated {
			gp = queryGoogle()
			corroborated = gp == "CN"
		}
		if corroborated {
			return attach(Result{
				Status:       StatusLocked,
				Region:       "CN",
				RegionSource: src,
				Reason:       "region_blocked",
				Evidence:     evidence + "，且独立地区证据印证 CN",
			})
		}
		r := uncertain("suspect_region", "YouTube 出现中国大陆绑定信号，缺少独立地区印证", nil)
		r.Region, r.PageRegion = "CN", "CN"
		return r
	}

	// 1) 重定向、挑战、HTTP 与传输结果：sw 旁证不能把这些扭转成 √。
	switch prem.code {
	case "bot_detected":
		return uncertain("bot_detected", "YouTube 返回 /sorry/ 或异常流量人机校验", prem.err)
	case "challenge":
		return uncertain("challenge", "YouTube 返回边缘挑战页，无法确认可用性", prem.err)
	case "consent_redirect":
		return uncertain("consent_redirect", "YouTube 跳转 consent.youtube.com 同意页，匿名内容未核实", nil)
	case "signin_redirect":
		return uncertain("signin_redirect", "YouTube 跳转 Google 账号登录页，匿名内容未核实", nil)
	case "google_cn":
		src := "youtube_google_cn_redirect"
		if sw.state == "ok" && sw.region == "CN" {
			src += "+sw"
		}
		return lockCN(src, "YouTube 重定向至 www.google.cn")
	case "rate_limited":
		return uncertain("rate_limited", "YouTube 返回 HTTP 429，无法确认可用性", prem.err)
	case "forbidden":
		return uncertain("forbidden_ambiguous", "YouTube 返回无地区结论的 HTTP 403，无法区分风控与限制", prem.err)
	case "http_error":
		return uncertain("http_error", fmt.Sprintf("YouTube HTTP %d，无法判断地区限制", prem.status), prem.err)
	case "foreign_redirect":
		return uncertain("foreign_redirect", "YouTube 重定向到非受信主机或降级连接", prem.err)
	case "timeout", "neterr":
		cause := prem.err
		if prem.code == "timeout" {
			if cause == nil {
				cause = context.DeadlineExceeded
			}
			return uncertain("timeout", "YouTube 请求超时", cause)
		}
		return uncertain("request_error", "YouTube 请求传输失败", cause)
	}

	if prem.identity == "none" {
		return uncertain("insufficient_evidence", "响应缺少 YouTube Premium 页面身份，拒绝仅凭地区码或营销词定性", nil)
	}
	if prem.scan.distinct > 1 {
		return uncertain("region_ambiguous", "YouTube 页面主地区字段出现多个不同国家码", nil)
	}
	if sw.state == "ok" && prem.scan.region != "" && sw.region != prem.scan.region {
		return uncertain("region_conflict", "YouTube /premium 与 sw.js_data 自识别国家不一致", nil)
	}

	// 2) CN 绑定信号：需独立地区证据印证才判 ×。
	premReg := prem.scan.region
	if premReg == "CN" || (prem.cnHint && (premReg == "" || premReg == "CN")) || (premReg == "" && sw.state == "ok" && sw.region == "CN" && prem.offer == "no_prem") {
		src := "youtube_premium"
		if sw.state == "ok" && sw.region == "CN" {
			src += "+sw"
		}
		return lockCN(src, "YouTube 页面给出中国大陆地区/页内 CN 绑定证据")
	}
	if prem.cnHint && premReg != "" && premReg != "CN" {
		return uncertain("region_conflict", "YouTube 页面同时含非 CN 主地区与 www.google.cn 标记", nil)
	}
	if sw.state == "ok" && sw.region == "CN" && premReg != "" && premReg != "CN" {
		// 前面双端不一致已拦截；此分支仅作防御。
		return uncertain("region_conflict", "YouTube sw.js_data 自识别 CN 与页面地区冲突", nil)
	}

	// 3) 选定非 CN 候选与平台侧地区来源（落地国只用于 CN 交叉核验，不单独给解锁项冠名地区）。
	cand, src := premReg, ""
	corroborated := false
	if cand != "" {
		src = "youtube_premium"
		if sw.state == "ok" && sw.region == cand {
			src, corroborated = "youtube_premium+sw", true
		}
	} else {
		switch {
		case prem.scan.invalidSeen:
			return uncertain("invalid_region", "YouTube 主地区字段不是有效 ISO-2 国家码", nil)
		case prem.scan.secState == "ambig":
			return uncertain("region_ambiguous", "YouTube 次级地区字段出现多个不同国家码", nil)
		case prem.scan.secState == "ok":
			cand = prem.scan.secRegion
			if sw.state == "ok" && sw.region == cand {
				src, corroborated = "youtube_premium_secondary+sw", true
			} else if gp := queryGoogle(); gp == cand {
				src, corroborated = "youtube_premium_secondary+gpol", true
			}
			if !corroborated {
				return uncertain("no_region", "YouTube 缺少主地区字段，次级地区未获独立印证", nil)
			}
		case sw.state == "ambig":
			return uncertain("region_ambiguous", "YouTube sw.js_data 地区字段内部不一致", nil)
		case sw.state == "ok":
			if gp := queryGoogle(); gp == sw.region {
				cand, src, corroborated = sw.region, "youtube_sw+gpol", true
			} else if validISOAlpha2(gp) && gp != sw.region {
				return uncertain("region_conflict", "YouTube 缺少主地区，sw.js_data 与 Google policies 自识别国家不一致", nil)
			} else if cross.gdist > 1 {
				return uncertain("region_ambiguous", "Google policies 国家字段存在多个不同有效代码", nil)
			} else if prem.offer == "yes" && prem.identity == "full" && land == sw.region && land != "" {
				// 完整报价页 + sw 地区 + 落地国一致，policies 不可用时不硬降级。
				cand, src, corroborated = sw.region, "youtube_premium+sw", true
			} else {
				return uncertain("no_region", "YouTube 页面缺少主地区，sw.js_data 地区未获 Google 自识别印证", nil)
			}
		default:
			if prem.identity == "full" && (prem.offer == "yes" || prem.offer == "no_prem" || prem.offer == "unverified") {
				if gp := queryGoogle(); validISOAlpha2(gp) && gp != "CN" {
					cand, src, corroborated = gp, "youtube_premium+gpol", true
				}
			}
			if cand == "" {
				return uncertain("no_region", "YouTube 页面缺少可印证的访问者地区", nil)
			}
		}
	}
	if cand == "CN" {
		return lockCN(src, "YouTube 跨源地区指向 CN")
	}
	if land == "CN" && !corroborated {
		if gp := queryGoogle(); gp == cand {
			src, corroborated = src+"+gpol", true
		} else {
			return uncertain("region_conflict", "YouTube 非 CN 候选与落地国 CN 相反，缺少第二独立源印证", nil)
		}
	}

	finish := func(note, reason, evidence string) Result {
		return attach(Result{
			Status:       StatusUnlocked,
			Region:       cand,
			Note:         note,
			Reason:       reason,
			RegionSource: src,
			Evidence:     evidence,
		})
	}

	switch prem.offer {
	case "no_prem":
		return finish("无会员", "youtube_no_premium",
			"YouTube 匿名页面可达，明确声明当前国家/地区不提供 YouTube Premium（免费含广告服务与会员区分）")
	case "unverified":
		if !corroborated {
			if gp := queryGoogle(); gp == cand {
				src, corroborated = src+"+gpol", true
			}
		}
		if !corroborated {
			return uncertain("country_unverified", "YouTube 明确提示无法核实国家，且缺少独立地区印证", nil)
		}
		return finish("会员未核实", "youtube_premium_unverified",
			"YouTube 页面可达但明确提示无法核实国家（代理/Payments 国家核验），会员报价未确认")
	case "yes":
		if prem.identity == "full" {
			return finish("", "youtube_premium_ok",
				"YouTube Premium 匿名页面身份与报价成立，未见地区不可用或国家未核实声明（未验证登录、Payments 资料国与播放）")
		}
		if !corroborated {
			if gp := queryGoogle(); gp == cand {
				src, corroborated = src+"+gpol", true
			}
		}
		if corroborated {
			return finish("会员未核实", "youtube_premium_unverified",
				"YouTube 页面部分身份成立且地区获独立印证，完整报价结构未核实")
		}
		return uncertain("insufficient_evidence", "YouTube 页面身份不完整，缺少完整报价结构", nil)
	default:
		if !corroborated {
			if gp := queryGoogle(); gp == cand {
				src, corroborated = src+"+gpol", true
			}
		}
		if corroborated && prem.identity == "full" {
			return finish("会员未核实", "youtube_premium_unverified",
				"YouTube 页面与地区成立，但未见明确会员报价或不可用声明")
		}
		return uncertain("insufficient_evidence", "YouTube 页面缺少会员可用性证据", nil)
	}
}
