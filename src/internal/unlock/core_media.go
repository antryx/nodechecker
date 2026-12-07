package unlock

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/andybalholm/brotli"
	"github.com/biter777/countries"
	"github.com/goccy/go-json"
)

var (
	reNetflixReqCountry = regexp.MustCompile(`"requestCountry"\s*:\s*\{[^}]*"id"\s*:\s*"([A-Za-z]{2})"`)
	reYouTubeGL         = regexp.MustCompile(`"INNERTUBE_CONTEXT_GL"\s*:\s*"([A-Z]{2})"`)
	reTikTokRegion      = regexp.MustCompile(`"region"\s*:\s*"([A-Z]{2})"`)
	reSpotifyCountry    = regexp.MustCompile(`"country"\s*:\s*"([A-Z]{2})"`)
)

func init() {
	Register(PlatformDef{
		ID:         "netflix",
		ColumnName: "Netflix",
		Category:   "Global",
		Detect:     detectNetflix,
	})
	Register(PlatformDef{
		ID:         "disney",
		ColumnName: "Disney+",
		Category:   "Global",
		Detect:     detectDisney,
	})
	Register(PlatformDef{
		ID:         "youtube",
		ColumnName: "YouTube",
		Category:   "Global",
		Detect:     detectYouTube,
	})
	Register(PlatformDef{
		ID:         "tiktok",
		ColumnName: "TikTok",
		Category:   "Global",
		Detect:     detectTikTok,
	})
	Register(PlatformDef{
		ID:         "spotify",
		ColumnName: "Spotify",
		Category:   "Global",
		Detect:     detectSpotify,
	})
}

type netflixTitleKind uint8

const (
	netflixLicensedTitle netflixTitleKind = iota
	netflixOwnedTitle
)

type netflixTitleSpec struct {
	id    string
	label string
	kind  netflixTitleKind
}

// 授权片池覆盖不同版权方与地区，降低单一旧剧区域下架把正常出口误判为「仅自制」。
// 候选去留依据云端实测的逐标题枚举分布校准；全部为公开匿名标题页，不携带任何登录 Cookie。
// 片池经公开订阅实测校准（2026-12，Issue #222）：Supernatural(70143825) 在全部样本中
// 零命中（多国已下架）故移除；The Flash(80027042) 在 FR/SE/TW/DE 补获 Breaking Bad 与
// LEGO Ninjago 均未命中的出口。自有片以 Squid Game(81040344) 优先，实测可播标记更早且更稳。
var netflixLicensedPool = []netflixTitleSpec{
	{id: "70143836", label: "Breaking Bad", kind: netflixLicensedTitle},
	{id: "81280792", label: "LEGO Ninjago", kind: netflixLicensedTitle},
	{id: "80027042", label: "The Flash", kind: netflixLicensedTitle},
}

var netflixOwnedPool = []netflixTitleSpec{
	{id: "81040344", label: "Squid Game", kind: netflixOwnedTitle},
	{id: "80018499", label: "Example Show / 自有片 80018499", kind: netflixOwnedTitle},
	{id: "80197526", label: "Sex Education", kind: netflixOwnedTitle},
}

// netflixTitleProbe 单标题探针结果。status 仅取 200（可用证据成立）/ 404（明确目录不可用）
// / 403（Netflix 地区或代理阻断标记）/ 0（未知或传输失败）；code 为固定安全诊断枚举。
type netflixTitleProbe struct {
	spec         netflixTitleSpec
	status       int
	code         string
	region       string
	regionSource string
	strong       bool
	bytesBucket  string
	markerBucket string
	err          error
}

func (p netflixTitleProbe) definiteNegative() bool {
	return p.err == nil && (p.status == http.StatusForbidden || p.status == http.StatusNotFound)
}

func (p netflixTitleProbe) token() string {
	bb, mb := p.bytesBucket, p.markerBucket
	if bb == "" {
		bb = "none"
	}
	if mb == "" {
		mb = "none"
	}
	return p.spec.id + "=" + p.code + "." + bb + "." + mb
}

func netflixProbeTokens(probes []netflixTitleProbe) string {
	parts := make([]string, 0, len(probes))
	for _, p := range probes {
		parts = append(parts, p.token())
	}
	return "[" + strings.Join(parts, " ") + "]"
}

// detectNetflix 以公开影片页面为证据判断可用性，不代表实际登录与播放一定成功。
//   - 任一授权片通过（非通用 og:title + 绑定该 ID 的 og:url/canonical，且无软不可用标记）→ √；
//   - 授权片池均明确不可用（404 / Oh no! / nsez-403），自有片池任一片通过 → √(仅自制)；
//   - 两轮全部探针均为 Netflix 阻断（nsez-403）→ ×；
//   - 证据矛盾、响应不完整或传输失败 → -，不冒充限制或解锁。
func detectNetflix(ctx context.Context, env *SharedEnv) Result {
	probes := make([]netflixTitleProbe, 0, len(netflixLicensedPool)+len(netflixOwnedPool))
	licensed := probeNetflixWave(ctx, env, netflixLicensedPool)
	probes = append(probes, licensed...)
	if p, ok := bestNetflixAvailable(licensed); ok {
		p = withNetflixWaveRegion(p, licensed)
		return Result{
			Status:       StatusUnlocked,
			Region:       p.region,
			RegionSource: p.regionSource,
			Evidence:     netflixPositiveEvidence(p) + " " + netflixProbeTokens(probes),
			Reason:       "netflix_licensed_ok",
		}
	}

	allLicensedNegative := len(licensed) > 0
	for _, p := range licensed {
		if !p.definiteNegative() {
			allLicensedNegative = false
			break
		}
	}
	if allLicensedNegative {
		owned := probeNetflixWave(ctx, env, netflixOwnedPool)
		probes = append(probes, owned...)
		if p, ok := bestNetflixAvailable(owned); ok {
			p = withNetflixWaveRegion(p, probes)
			return Result{
				Status:       StatusUnlocked,
				Region:       p.region,
				RegionSource: p.regionSource,
				Note:         "仅自制",
				Evidence:     "授权片池均不可用，自有片 " + p.spec.id + "（" + p.spec.label + "）页面证据成立 " + netflixProbeTokens(probes),
				Reason:       "netflix_originals_only",
			}
		}
		if netflixAllForbidden(probes) {
			return Result{
				Status:   StatusLocked,
				Region:   netflixWaveRegion(netflixTitleProbe{}, probes),
				Evidence: "全部探针标题均返回 Netflix 地区/代理阻断标记 " + netflixProbeTokens(probes),
				Reason:   "netflix_geo_blocked",
			}
		}
	}
	reason, cause := netflixUncertainReason(probes)
	summary := "Netflix 影片页面证据不足 " + netflixProbeTokens(probes)
	return Result{
		Status:   StatusError,
		Region:   netflixWaveRegion(netflixTitleProbe{}, probes),
		Reason:   reason,
		Err:      &netflixProbeSummaryError{summary: summary, cause: cause},
		Evidence: summary,
	}
}

// netflixProbeSummaryError 的 Error() 仅暴露固定 ID 与枚举；Unwrap() 保留代表性底层网络错误，
// 让 detectWithRetry 的 errors.Is/As 仍能识别 io.ErrUnexpectedEOF / net.Error 等可重试故障。
type netflixProbeSummaryError struct {
	summary string
	cause   error
}

func (e *netflixProbeSummaryError) Error() string { return e.summary }
func (e *netflixProbeSummaryError) Unwrap() error { return e.cause }

func netflixUncertainReason(probes []netflixTitleProbe) (string, error) {
	hasCode := func(codes ...string) (netflixTitleProbe, bool) {
		for _, p := range probes {
			for _, c := range codes {
				if p.code == c {
					return p, true
				}
			}
		}
		return netflixTitleProbe{}, false
	}
	if _, ok := hasCode("challenge"); ok {
		return "challenge", nil
	}
	if _, ok := hasCode("rate_limited"); ok {
		return "rate_limited", nil
	}
	if p, ok := hasCode("timeout"); ok {
		return "request_error", p.err
	}
	if p, ok := hasCode("read_error", "neterr"); ok && isTransientNetError(p.err) {
		return "request_error", p.err
	}
	if p, ok := hasCode("read_error", "neterr"); ok {
		return "request_error", p.err
	}
	for _, p := range probes {
		if strings.HasPrefix(p.code, "http_") && p.code != "http_404" {
			return "http_error", p.err
		}
	}
	if p, ok := hasCode("foreign_redirect"); ok {
		return "foreign_redirect", p.err
	}
	return "insufficient_evidence", nil
}

// probeNetflixWave 并发探测一组标题；一旦出现可用证据即取消同波其余请求，避免慢标题拖住整组。
func probeNetflixWave(ctx context.Context, env *SharedEnv, pool []netflixTitleSpec) []netflixTitleProbe {
	waveCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	var redirectMu sync.Mutex
	redirectRegion := ""
	cli := &http.Client{
		Transport: env.BaseTransport,
		Timeout:   0,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 4 || !isNetflixHTTPSURL(req.URL) {
				return http.ErrUseLastResponse
			}
			if r := parseNetflixRegionURL(req.URL.String()); r != "" {
				redirectMu.Lock()
				if redirectRegion == "" {
					redirectRegion = r
				}
				redirectMu.Unlock()
			}
			return nil
		},
	}
	type indexedProbe struct {
		idx int
		p   netflixTitleProbe
	}
	ch := make(chan indexedProbe, len(pool))
	for i, spec := range pool {
		go func(idx int, spec netflixTitleSpec) {
			p := probeNetflixTitle(waveCtx, cli, spec)
			redirectMu.Lock()
			if p.region == "" && redirectRegion != "" {
				p.region, p.regionSource = redirectRegion, "netflix_redirect"
			}
			redirectMu.Unlock()
			ch <- indexedProbe{idx: idx, p: p}
		}(i, spec)
	}
	out := make([]netflixTitleProbe, len(pool))
	for i := range out {
		out[i] = netflixTitleProbe{spec: pool[i], code: "skipped"}
	}
	var grace *time.Timer
	var graceC <-chan time.Time
	doneC := ctx.Done()
	defer func() {
		if grace != nil {
			grace.Stop()
		}
	}()
	for remaining := len(pool); remaining > 0; {
		select {
		case item := <-ch:
			remaining--
			// 兄弟探针已命中触发 wave cancel（父 ctx 仍存活）时，被中止的在途请求是 skipped，
			// 不能记成 neterr/read_error，否则既污染诊断又可能误导重试与原因归类。
			if waveCtx.Err() != nil && ctx.Err() == nil && item.p.status == 0 &&
				(item.p.code == "neterr" || item.p.code == "read_error" || item.p.code == "skipped") {
				item.p.code = "skipped"
				item.p.err = nil
			}
			out[item.idx] = item.p
			if item.p.err == nil && item.p.status == http.StatusOK {
				if item.p.region != "" && item.p.strong {
					cancel()
				} else if grace == nil {
					// 已证明非自制可用；给在途兄弟最多 300ms 补齐地区或剧集级强证据，不空等整轮超时。
					grace = time.NewTimer(300 * time.Millisecond)
					graceC = grace.C
				}
			}
		case <-graceC:
			graceC = nil
			cancel()
		case <-doneC:
			doneC = nil
			cancel()
		}
	}
	return out
}

func bestNetflixAvailable(probes []netflixTitleProbe) (netflixTitleProbe, bool) {
	for _, wantStrong := range []bool{true, false} {
		for _, wantRegion := range []bool{true, false} {
			for _, p := range probes {
				if p.err == nil && p.status == http.StatusOK && p.strong == wantStrong && (p.region != "") == wantRegion {
					return p, true
				}
			}
		}
	}
	return netflixTitleProbe{}, false
}

func netflixAllForbidden(probes []netflixTitleProbe) bool {
	if len(probes) == 0 {
		return false
	}
	for _, p := range probes {
		if p.err != nil || p.status != http.StatusForbidden {
			return false
		}
	}
	return true
}

func withNetflixWaveRegion(primary netflixTitleProbe, probes []netflixTitleProbe) netflixTitleProbe {
	if primary.region != "" {
		return primary
	}
	for _, p := range probes {
		if p.region != "" {
			primary.region, primary.regionSource = p.region, p.regionSource
			return primary
		}
	}
	return primary
}

func netflixWaveRegion(primary netflixTitleProbe, probes []netflixTitleProbe) string {
	return withNetflixWaveRegion(primary, probes).region
}

func netflixPositiveEvidence(p netflixTitleProbe) string {
	if p.strong {
		return "授权片 " + p.spec.id + "（" + p.spec.label + "）页面含标题绑定与剧集/可播标记"
	}
	return "授权片 " + p.spec.id + "（" + p.spec.label + "）页面标题与 ID 绑定成立"
}

func isNetflixHTTPSURL(u *url.URL) bool {
	if u == nil || !strings.EqualFold(u.Scheme, "https") || u.Port() != "" || u.User != nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	return host == "www.netflix.com" || host == "netflix.com"
}

func validNetflixCountry(cc string) bool {
	cc = strings.ToUpper(strings.TrimSpace(cc))
	if len(cc) != 2 || cc[0] < 'A' || cc[0] > 'Z' || cc[1] < 'A' || cc[1] > 'Z' || cc == "AN" {
		return false
	}
	c := countries.ByName(cc)
	// 必须精确等于 ISO 3166-1 alpha-2：ByName 会把 JA 模糊匹配到 JM(Jamaica)、UK 到 GB、XX 到 None。
	return c != countries.Unknown && c.Alpha2() == cc
}

const (
	maxNetflixBody         = 4 * 1024 * 1024
	minNetflixPositiveScan = 512 * 1024 // <head> 后仍需覆盖 jawbone 区域，避免漏掉「Oh no! 本国不可看」软不可用
	netflixStreamChunk     = 32 * 1024
	netflixStreamOverlap   = 256
)

func netflixSizeBucket(n int) string {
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

var (
	reNetflixMetaTag    = regexp.MustCompile(`(?is)<meta\b[^>]*>`)
	reNetflixLinkTag    = regexp.MustCompile(`(?is)<link\b[^>]*>`)
	reNetflixAttrDouble = regexp.MustCompile(`(?is)\b([a-zA-Z:-]+)\s*=\s*"([^"]*)"`)
	reNetflixAttrSingle = regexp.MustCompile(`(?is)\b([a-zA-Z:-]+)\s*=\s*'([^']*)'`)
	reNetflixTitlePath  = regexp.MustCompile(`^/(?:[a-zA-Z]{2}(?:-[a-zA-Z]{2})?/)?title/([0-9]+)/?$`)
	reNetflixCountryNm  = regexp.MustCompile(`"id"\s*:\s*"([A-Za-z]{2})"\s*,\s*"countryName"\s*:\s*"[^"]*"`)
)

func netflixTagAttrs(tag string) map[string]string {
	attrs := make(map[string]string, 6)
	for _, m := range reNetflixAttrDouble.FindAllStringSubmatch(tag, -1) {
		attrs[strings.ToLower(m[1])] = html.UnescapeString(m[2])
	}
	for _, m := range reNetflixAttrSingle.FindAllStringSubmatch(tag, -1) {
		k := strings.ToLower(m[1])
		if _, exists := attrs[k]; !exists {
			attrs[k] = html.UnescapeString(m[2])
		}
	}
	return attrs
}

func netflixURLTitleID(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || !isNetflixHTTPSURL(u) {
		return ""
	}
	if m := reNetflixTitlePath.FindStringSubmatch(u.Path); len(m) > 1 {
		return m[1]
	}
	return ""
}

func netflixGenericTitle(title string) bool {
	t := strings.ToLower(strings.TrimSpace(title))
	if t == "" {
		return true
	}
	for _, bad := range []string{
		"netflix", "netflix error", "page not found", "not found", "404",
		"access denied", "just a moment", "netflix - watch", "netflix – watch", "netflix — watch",
	} {
		if t == bad || strings.HasPrefix(t, "netflix - watch") || strings.HasPrefix(t, "netflix – watch") || strings.HasPrefix(t, "netflix — watch") {
			return true
		}
	}
	return false
}

type netflixHeadCheck struct {
	hasOGTitle   bool
	genericTitle bool
	boundID      bool
}

func checkNetflixHead(buf []byte, id string, headEnd int) netflixHeadCheck {
	head := buf
	if headEnd >= 0 && headEnd < len(buf) {
		head = buf[:headEnd]
	}
	var res netflixHeadCheck
	for _, m := range reNetflixMetaTag.FindAll(head, -1) {
		attrs := netflixTagAttrs(string(m))
		switch strings.ToLower(attrs["property"]) {
		case "og:title":
			res.hasOGTitle = true
			if netflixGenericTitle(attrs["content"]) {
				res.genericTitle = true
			}
		case "og:url":
			if netflixURLTitleID(attrs["content"]) == id {
				res.boundID = true
			}
		}
	}
	for _, m := range reNetflixLinkTag.FindAll(head, -1) {
		attrs := netflixTagAttrs(string(m))
		if strings.Contains(strings.ToLower(attrs["rel"]), "canonical") && netflixURLTitleID(attrs["href"]) == id {
			res.boundID = true
		}
	}
	return res
}

func netflixCountryUnavailable(lower string) bool {
	for _, tok := range []string{
		"isn't available to watch in your country",
		"isn’t available to watch in your country",
		"not available to watch in your country",
		"currently isn't available to watch",
		"currently isn’t available to watch",
		"title is not available in your current region",
	} {
		if strings.Contains(lower, tok) {
			return true
		}
	}
	return false
}

func netflixStrongPlayable(lower string) bool {
	return strings.Contains(lower, `data-uia="episodes"`) ||
		strings.Contains(lower, `data-uia='episodes'`) ||
		strings.Contains(lower, "playablevideo") ||
		strings.Contains(lower, `"isplayable":true`) ||
		strings.Contains(lower, `property="og:video"`)
}

func netflixUpcomingOnly(lower string) bool {
	return strings.Contains(lower, `data-uia="remind-me"`) ||
		strings.Contains(lower, `data-uia="remind-me-button"`) ||
		strings.Contains(lower, `"isupcoming":true`) ||
		strings.Contains(lower, `"availability":"upcoming"`)
}

// netflixBufferVerdict 对当前已读缓冲做判定；final 表示已遇 </html>、EOF、Content-Length 或上限。
func netflixBufferVerdict(buf []byte, id string, httpCode int, truncated, final bool) (code string, status int, strong bool, markerAt int, stop bool) {
	lower := strings.ToLower(string(buf))
	findIdx := func(tok string) int {
		if i := strings.Index(lower, tok); i >= 0 {
			return i
		}
		return -1
	}
	if i := findIdx("cf_chl"); i >= 0 {
		return "challenge", 0, false, i, true
	}
	if i := findIdx("just a moment"); i >= 0 {
		return "challenge", 0, false, i, true
	}
	// 非 200/403/404（尤其 429）先看状态码，避免把 429 页里的字样当成 Netflix 结论。
	if httpCode != http.StatusOK && httpCode != http.StatusForbidden && httpCode != http.StatusNotFound {
		if httpCode == http.StatusTooManyRequests {
			return "rate_limited", 0, false, 0, true
		}
		return fmt.Sprintf("http_%d", httpCode), 0, false, 0, true
	}
	if i := findIdx("nsez-403"); i >= 0 {
		return "nsez_403", http.StatusForbidden, false, i, true
	}
	if i := findIdx("page-404"); i >= 0 {
		return "page_404", http.StatusNotFound, false, i, true
	}

	headEnd := findIdx("</head>")
	htmlEnd := findIdx("</html>")
	final = final || htmlEnd >= 0
	head := checkNetflixHead(buf, id, headEnd)
	strongPlay := netflixStrongPlayable(lower)

	// 国家不可用显式文案即便与标题元数据同页出现，也说明本片在该国不可看。
	for _, tok := range []string{
		"isn't available to watch in your country",
		"isn’t available to watch in your country",
		"not available to watch in your country",
		"currently isn't available to watch",
		"currently isn’t available to watch",
		"title is not available in your current region",
	} {
		if i := findIdx(tok); i >= 0 {
			return "country_unavailable", http.StatusNotFound, false, i, true
		}
	}
	if i := findIdx("oh no!"); i >= 0 {
		// <head> 内的 og:description 可能含口语 "Oh no!"：只有出现在 </head> 之后、
		// 整页无 <head> 的正文/合成错误页，或显式 Netflix Error 页时才作错误证据（含 final）。
		inBody := (headEnd >= 0 && i > headEnd) || (headEnd < 0 && findIdx("<head") < 0)
		if inBody || findIdx("netflix error") >= 0 {
			if netflixCountryUnavailable(lower) {
				return "country_unavailable", http.StatusNotFound, false, i, true
			}
			return "oh_no", http.StatusNotFound, false, i, true
		}
	}

	if httpCode == http.StatusOK && head.hasOGTitle && !head.genericTitle && head.boundID {
		if strongPlay && (len(buf) >= minNetflixPositiveScan || htmlEnd >= 0) {
			return "ok_strong", http.StatusOK, true, min(len(buf), max(headEnd, 0)), true
		}
		if final && !truncated && !netflixUpcomingOnly(lower) {
			if strongPlay {
				return "ok_strong", http.StatusOK, true, len(buf), true
			}
			return "ok_meta", http.StatusOK, false, len(buf), true
		}
		if final && truncated && strongPlay {
			return "ok_strong", http.StatusOK, true, len(buf), true
		}
		if final && netflixUpcomingOnly(lower) {
			return "remind_me", 0, false, len(buf), true
		}
		return "pending", 0, strongPlay, 0, false
	}

	if (httpCode == http.StatusNotFound || httpCode == http.StatusForbidden) && (final || headEnd >= 0 || len(buf) >= 128*1024) {
		if httpCode == http.StatusNotFound {
			return "http_404", http.StatusNotFound, false, min(len(buf), max(headEnd, 0)), true
		}
		// 裸 403 无 nsez-403：可能是通用 WAF，不当作 Netflix 地区结论。
		return "http_403", 0, false, min(len(buf), max(headEnd, 0)), true
	}

	if final {
		switch {
		case httpCode == http.StatusNotFound:
			return "http_404", http.StatusNotFound, false, len(buf), true
		case httpCode == http.StatusForbidden:
			return "http_403", 0, false, len(buf), true
		case len(buf) == 0:
			return "empty", 0, false, 0, true
		case netflixUpcomingOnly(lower) && head.hasOGTitle && head.boundID:
			return "remind_me", 0, false, len(buf), true
		case head.hasOGTitle && head.genericTitle:
			return "generic_meta", 0, false, len(buf), true
		case head.hasOGTitle && !head.boundID:
			return "id_unbound", 0, false, len(buf), true
		case truncated:
			return "truncated", 0, false, len(buf), true
		default:
			return "no_og", 0, false, len(buf), true
		}
	}
	return "pending", 0, strongPlay, 0, false
}

// netflixWindowNeedsScan 预筛当前新增块（含跨块重叠尾部）：无关注标记且未到正向提前停读
// 门槛时不重扫整个缓冲，避免大体积无标记响应产生 O(n²) 扫描。
func netflixWindowNeedsScan(windowLower string, bufLen int) bool {
	if bufLen >= minNetflixPositiveScan {
		return true
	}
	for _, tok := range []string{
		"</head>", "</html>", "oh no!", "nsez-", "page-404", "cf_chl", "just a moment",
		"available to watch", "current region", "netflix error", "episodes", "playablevideo",
		"isplayable", "og:video", "remind-me", "isupcoming",
	} {
		if strings.Contains(windowLower, tok) {
			return true
		}
	}
	return false
}

func probeNetflixTitle(ctx context.Context, cli *http.Client, spec netflixTitleSpec) netflixTitleProbe {
	p := netflixTitleProbe{spec: spec, bytesBucket: "none", markerBucket: "none"}
	titleURL := "https://www.netflix.com/title/" + spec.id
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, titleURL, nil)
	if err != nil {
		p.code, p.err = "neterr", err
		return p
	}
	req.Header.Set("User-Agent", defaultDesktopUA)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")
	req.Header.Set("Accept-Encoding", "gzip")

	resp, err := cli.Do(req)
	if err != nil {
		p.code = "neterr"
		if isTimeoutErr(err) || errors.Is(err, context.DeadlineExceeded) {
			p.code = "timeout"
		}
		if errors.Is(err, context.Canceled) && ctx.Err() == nil {
			p.code = "skipped"
			p.err = nil
			return p
		}
		p.err = err
		return p
	}
	defer resp.Body.Close()

	finalURL := ""
	if resp.Request != nil && resp.Request.URL != nil {
		finalURL = resp.Request.URL.String()
	}
	if finalURL != "" {
		if u, parseErr := url.Parse(finalURL); parseErr != nil || !isNetflixHTTPSURL(u) {
			p.code = "foreign_redirect"
			p.err = fmt.Errorf("Netflix 重定向到其他站点，无法确认可用性")
			return p
		}
	}
	p.region = parseNetflixRegionURL(resp.Header.Get("X-Originating-Url"))
	if p.region != "" {
		p.regionSource = "netflix_originating_url"
	} else if r := parseNetflixRegionURL(finalURL); r != "" {
		p.region, p.regionSource = r, "netflix_final_url"
	}

	var reader io.Reader = resp.Body
	switch strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Encoding"))) {
	case "gzip":
		gz, gzErr := gzip.NewReader(resp.Body)
		if gzErr != nil {
			p.code, p.err = "read_error", fmt.Errorf("Netflix gzip 解压失败: %w", gzErr)
			return p
		}
		defer gz.Close()
		reader = gz
	case "br":
		reader = brotli.NewReader(resp.Body)
	}

	buf := make([]byte, 0, 256*1024)
	chunk := make([]byte, netflixStreamChunk)
	truncated := false
	for {
		remain := maxNetflixBody - len(buf)
		if remain <= 0 {
			truncated = true
			break
		}
		limit := min(netflixStreamChunk, remain)
		n, readErr := reader.Read(chunk[:limit])
		if n > 0 {
			tailStart := max(0, len(buf)-netflixStreamOverlap)
			window := strings.ToLower(string(buf[tailStart:]) + string(chunk[:n]))
			buf = append(buf, chunk[:n]...)
			completeEntity := resp.ContentLength > 0 && int64(len(buf)) >= resp.ContentLength
			nonHTMLStatus := resp.StatusCode != http.StatusOK
			if completeEntity || nonHTMLStatus || netflixWindowNeedsScan(window, len(buf)) {
				code, status, strong, markerAt, stop := netflixBufferVerdict(buf, spec.id, resp.StatusCode, false, completeEntity)
				if stop {
					return finishNetflixProbe(p, buf, code, status, strong, markerAt, false, nil)
				}
			}
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				code, status, strong, markerAt, _ := netflixBufferVerdict(buf, spec.id, resp.StatusCode, false, true)
				return finishNetflixProbe(p, buf, code, status, strong, markerAt, false, nil)
			}
			// 对端中途断流：已确证的正负证据不因尾部读取失败被抹掉。
			code, status, strong, markerAt, _ := netflixBufferVerdict(buf, spec.id, resp.StatusCode, false, true)
			if (status == http.StatusOK && strong) || status == http.StatusForbidden || status == http.StatusNotFound || code == "challenge" || code == "rate_limited" {
				return finishNetflixProbe(p, buf, code, status, strong, markerAt, false, nil)
			}
			p.code = "read_error"
			if errors.Is(readErr, context.Canceled) && ctx.Err() == nil {
				p.code = "skipped"
				p.bytesBucket = netflixSizeBucket(len(buf))
				return p
			}
			p.bytesBucket = netflixSizeBucket(len(buf))
			p.err = fmt.Errorf("Netflix 响应读取失败: %w", readErr)
			return p
		}
	}
	code, status, strong, markerAt, _ := netflixBufferVerdict(buf, spec.id, resp.StatusCode, truncated, true)
	return finishNetflixProbe(p, buf, code, status, strong, markerAt, truncated, nil)
}

func finishNetflixProbe(p netflixTitleProbe, buf []byte, code string, status int, strong bool, markerAt int, truncated bool, err error) netflixTitleProbe {
	if code == "pending" {
		code = "no_og"
	}
	if len(buf) > 0 {
		// 页面级请求国家优先于路径前缀：/es/、/ar/、/sv/ 等双字母既可能是语言也可能是国家。
		if m := reNetflixReqCountry.FindSubmatch(buf); len(m) > 1 && validNetflixCountry(string(m[1])) {
			p.region, p.regionSource = strings.ToUpper(string(m[1])), "netflix_request_country"
		} else if m := reNetflixCountryNm.FindSubmatch(buf); len(m) > 1 && validNetflixCountry(string(m[1])) {
			p.region, p.regionSource = strings.ToUpper(string(m[1])), "netflix_country_name"
		}
	}
	p.code, p.status, p.strong = code, status, strong
	p.bytesBucket = netflixSizeBucket(len(buf))
	p.markerBucket = netflixSizeBucket(markerAt)
	if status == 0 && err == nil {
		switch code {
		case "challenge":
			err = fmt.Errorf("Netflix 返回验证页，无法确认可用性")
		case "rate_limited":
			err = fmt.Errorf("Netflix 接口 HTTP 429，无法确认可用性")
		case "foreign_redirect":
			err = fmt.Errorf("Netflix 重定向到其他站点，无法确认可用性")
		default:
			if truncated || code == "truncated" {
				err = fmt.Errorf("Netflix 响应不完整且缺少有效证据（%s）", code)
			} else if strings.HasPrefix(code, "http_") {
				err = fmt.Errorf("Netflix 接口 %s，无法确认可用性", strings.ReplaceAll(code, "_", " "))
			} else {
				err = fmt.Errorf("Netflix 影片页面缺少有效证据（%s）", code)
			}
		}
	}
	p.err = err
	return p
}

var reNetflixLocaleURL = regexp.MustCompile(`^/([a-zA-Z]{2})(?:-[a-zA-Z]{2})?/title/[0-9]+/?$`)

func parseNetflixRegionURL(raw string) string {
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	if u.Host != "" {
		schemeOK := strings.EqualFold(u.Scheme, "https") || strings.EqualFold(u.Scheme, "http")
		host := strings.ToLower(u.Hostname())
		hostOK := host == "www.netflix.com" || host == "netflix.com"
		if !schemeOK || !hostOK || u.Port() != "" || u.User != nil {
			return ""
		}
	}
	if m := reNetflixLocaleURL.FindStringSubmatch(u.Path); len(m) > 1 && validNetflixCountry(m[1]) {
		return strings.ToUpper(m[1])
	}
	return ""
}

// detectDisney 使用 Disney+ 匿名设备流程，只反映网络侧的地区支持，
// 不验证账号、订阅、权益或实际播放。
func detectDisney(ctx context.Context, env *SharedEnv) Result {
	const auth = "Bearer ZGlzbmV5JmJyb3dzZXImMS4wLjA.Cu56AgSfBTDag5NiRA81oLHkDZfu5L3CKadnefEAY84"
	const base = "https://disney.api.edge.bamgrid.com"
	cli := env.NewClient(5)
	headers := map[string]string{"Authorization": auth, "Content-Type": "application/json"}
	code, body, _, err := doRequestRead(ctx, cli, http.MethodPost, base+"/devices", headers, strings.NewReader(`{"deviceFamily":"browser","applicationRuntime":"chrome","deviceProfile":"windows","attributes":{}}`), 256*1024)
	if err != nil {
		return fmtErr(err)
	}
	if strings.Contains(strings.ToLower(string(body)), "cf_chl") || strings.Contains(strings.ToLower(string(body)), "just a moment") {
		return fmtErr(fmt.Errorf("Disney+ 返回验证页，无法确认可用性"))
	}
	if (code == http.StatusOK || code == http.StatusBadRequest || code == http.StatusForbidden) && strings.Contains(strings.ToLower(string(body)), "forbidden-location") {
		return fmtLockedReason("forbidden_location", "Disney+ 设备接口返回 forbidden-location")
	}
	var device struct {
		Assertion string `json:"assertion"`
	}
	if code < 200 || code >= 300 || json.Unmarshal(body, &device) != nil || device.Assertion == "" {
		return fmtErr(fmt.Errorf("Disney+ 设备注册失败 HTTP %d", code))
	}
	form := url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:token-exchange"}, "latitude": {"0"}, "longitude": {"0"}, "platform": {"browser"}, "subject_token": {device.Assertion}, "subject_token_type": {"urn:bamtech:params:oauth:token-type:device"}}
	headers["Content-Type"] = "application/x-www-form-urlencoded"
	code, body, _, err = doRequestRead(ctx, cli, http.MethodPost, base+"/token", headers, strings.NewReader(form.Encode()), 256*1024)
	if err != nil {
		return fmtErr(err)
	}
	if strings.Contains(strings.ToLower(string(body)), "cf_chl") || strings.Contains(strings.ToLower(string(body)), "just a moment") {
		return fmtErr(fmt.Errorf("Disney+ 返回验证页，无法确认可用性"))
	}
	if (code == http.StatusOK || code == http.StatusBadRequest || code == http.StatusForbidden) && strings.Contains(strings.ToLower(string(body)), "forbidden-location") {
		return fmtLockedReason("forbidden_location", "Disney+ 令牌接口返回 forbidden-location")
	}
	var token struct {
		Refresh string `json:"refresh_token"`
	}
	if code < 200 || code >= 300 || json.Unmarshal(body, &token) != nil || token.Refresh == "" {
		return fmtErr(fmt.Errorf("Disney+ 令牌响应无法确认 HTTP %d", code))
	}
	payload, _ := json.Marshal(map[string]any{"query": "mutation refreshToken($input: RefreshTokenInput!) { refreshToken(refreshToken: $input) { activeSession { sessionId } } }", "variables": map[string]any{"input": map[string]string{"refreshToken": token.Refresh}}})
	headers["Content-Type"] = "application/json"
	code, body, _, err = doRequestRead(ctx, cli, http.MethodPost, base+"/graph/v1/device/graphql", headers, bytes.NewReader(payload), 256*1024)
	if err != nil {
		return fmtErr(err)
	}
	if strings.Contains(strings.ToLower(string(body)), "cf_chl") || strings.Contains(strings.ToLower(string(body)), "just a moment") {
		return fmtErr(fmt.Errorf("Disney+ 返回验证页，无法确认可用性"))
	}
	if (code == http.StatusOK || code == http.StatusBadRequest || code == http.StatusForbidden) && strings.Contains(strings.ToLower(string(body)), "forbidden-location") {
		return fmtLockedReason("forbidden_location", "Disney+ 会话接口返回 forbidden-location")
	}
	var response struct {
		Errors     []json.RawMessage `json:"errors"`
		Extensions struct {
			SDK struct {
				Session struct {
					Supported *bool `json:"inSupportedLocation"`
					Location  struct {
						Country string `json:"countryCode"`
					} `json:"location"`
				} `json:"session"`
			} `json:"sdk"`
		} `json:"extensions"`
	}
	if code < 200 || code >= 300 || json.Unmarshal(body, &response) != nil || len(response.Errors) > 0 || response.Extensions.SDK.Session.Supported == nil {
		return fmtErr(fmt.Errorf("Disney+ 地区响应无法确认 HTTP %d", code))
	}
	if !*response.Extensions.SDK.Session.Supported {
		return fmtLockedReason("unsupported_location", "Disney+ 会话报告不在支持地区")
	}
	return fmtUnlocked(strings.ToUpper(response.Extensions.SDK.Session.Location.Country))
}

// detectYouTube 使用 YouTube 页面信号检测可用性及 Premium 会员区域。
// readYouTubePremium 流式读取 YouTube Premium 页面并在拿到确证后提前停读。
// 旧实现无条件读满最多 1.6MB，0.1MB/s 慢节点在 10s 平台超时内必然拉不完而显示「-」；
// 现在挑战页 / 无会员声明一旦命中即停，Premium 标记 + 地区码在读满 256KB 后即停，硬上限 1.2MB。
func readYouTubePremium(ctx context.Context, cli *http.Client, headers map[string]string) (int, []byte, string, error) {
	const (
		maxScanBytes        = 1200 * 1024
		minPremiumScanBytes = 256 * 1024
		chunkSize           = 32 * 1024
	)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://www.youtube.com/premium", nil)
	if err != nil {
		return 0, nil, "", err
	}
	req.Header.Set("User-Agent", defaultDesktopUA)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	req.Header.Set("Accept-Encoding", "gzip")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := cli.Do(req)
	if err != nil {
		return 0, nil, "", err
	}
	defer resp.Body.Close()
	finalURL := ""
	if resp.Request != nil && resp.Request.URL != nil {
		finalURL = resp.Request.URL.String()
	}
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 16*1024))
		return resp.StatusCode, nil, finalURL, nil
	}
	var reader io.Reader = resp.Body
	if strings.EqualFold(strings.TrimSpace(resp.Header.Get("Content-Encoding")), "gzip") {
		gz, gzErr := gzip.NewReader(resp.Body)
		if gzErr != nil {
			return resp.StatusCode, nil, finalURL, gzErr
		}
		defer gz.Close()
		reader = gz
	}

	hasYouTubeMarker := func(s string) bool {
		return strings.Contains(s, "ytInitialData") || strings.Contains(s, "ytcfg.set") || strings.Contains(s, `"INNERTUBE_CONTEXT"`)
	}
	hasUnavailable := func(s string) bool {
		return strings.Contains(s, "YouTube Premium is not available in your country") || strings.Contains(s, "not available in your country")
	}
	hasChallenge := func(lower string) bool {
		return strings.Contains(lower, "cf_chl") || strings.Contains(lower, "just a moment")
	}

	var buf []byte
	chunk := make([]byte, chunkSize)
	for len(buf) < maxScanBytes {
		limit := min(chunkSize, maxScanBytes-len(buf))
		n, readErr := reader.Read(chunk[:limit])
		if n > 0 {
			buf = append(buf, chunk[:n]...)
			s := string(buf)
			lower := strings.ToLower(s)
			if hasChallenge(lower) {
				return resp.StatusCode, buf, finalURL, nil
			}
			if hasYouTubeMarker(s) {
				if hasUnavailable(s) {
					return resp.StatusCode, buf, finalURL, nil
				}
				isPremium := strings.Contains(s, "YouTube Premium") || strings.Contains(s, "YouTube and YouTube Music ad-free")
				if m := reYouTubeGL.FindSubmatch(buf); len(m) > 1 && (string(m[1]) == "CN" || (isPremium && len(buf) >= minPremiumScanBytes)) {
					return resp.StatusCode, buf, finalURL, nil
				}
			}
		}
		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				return resp.StatusCode, buf, finalURL, nil
			}
			// 已拿到明确挑战页或无会员声明时，对端提前断流不抹掉已确证证据。
			if len(buf) > 0 {
				s := string(buf)
				if hasChallenge(strings.ToLower(s)) || (hasYouTubeMarker(s) && hasUnavailable(s)) {
					return resp.StatusCode, buf, finalURL, nil
				}
			}
			return resp.StatusCode, buf, finalURL, readErr
		}
	}
	return resp.StatusCode, buf, finalURL, nil
}

func detectYouTube(ctx context.Context, env *SharedEnv) Result {
	cli := env.NewClient(5)
	headers := map[string]string{
		"Accept-Language": "en-US,en;q=0.9",
		"Cookie":          "YSC=BiCUU3-5Gdk; CONSENT=YES+cb.20220301-11-p0.en+FX+700; GPS=1",
	}
	code, body, finalURL, err := readYouTubePremium(ctx, cli, headers)
	if err != nil {
		return fmtErr(err)
	}
	if code != http.StatusOK {
		return fmtErrReason("http_error", fmt.Errorf("YouTube HTTP %d，无法判断地区限制", code))
	}

	bodyStr := string(body)
	lowerBody := strings.ToLower(bodyStr)
	if strings.Contains(lowerBody, "cf_chl") || strings.Contains(lowerBody, "just a moment") {
		return fmtErrReason("challenge", fmt.Errorf("YouTube 返回验证页，无法确认可用性"))
	}
	u, parseErr := url.Parse(finalURL)
	if parseErr != nil || !strings.EqualFold(u.Hostname(), "www.youtube.com") {
		return fmtErrReason("foreign_redirect", fmt.Errorf("YouTube 重定向到其他站点，无法确认可用性"))
	}

	// 通用营销文字或地区码不能证明这是有效的 YouTube Premium 页面。
	isYouTubePage := strings.Contains(bodyStr, "ytInitialData") || strings.Contains(bodyStr, "ytcfg.set") || strings.Contains(bodyStr, `"INNERTUBE_CONTEXT"`)
	isPremium := isYouTubePage && (strings.Contains(bodyStr, "YouTube Premium") ||
		strings.Contains(bodyStr, "YouTube and YouTube Music ad-free"))
	isNotAvailable := strings.Contains(bodyStr, "YouTube Premium is not available in your country") ||
		strings.Contains(bodyStr, "not available in your country")

	region := ""
	if m := reYouTubeGL.FindSubmatch(body); len(m) > 1 {
		region = string(m[1])
	}
	if region == "CN" {
		return fmtErrReason("insufficient_evidence", fmt.Errorf("YouTube 地区码不能单独证明限制"))
	}

	if isNotAvailable && isYouTubePage {
		if gCountry := env.GetGoogleCountry(ctx); gCountry != "" {
			if gCountry == "CN" {
				return fmtErrReason("insufficient_evidence", fmt.Errorf("YouTube 地区码不能单独证明限制"))
			}
			if region == "" {
				region = gCountry
			}
		}
		if region != "" {
			return Result{Status: StatusUnlocked, Region: region, Note: "无会员"}
		}
		return fmtErrReason("insufficient_evidence", fmt.Errorf("YouTube 页面缺少可用性证据"))
	}

	if !isPremium {
		return fmtErrReason("insufficient_evidence", fmt.Errorf("YouTube 页面缺少可用性证据"))
	}
	if region == "" {
		region = env.GetGoogleCountry(ctx)
	}
	return fmtUnlocked(region)
}

// detectTikTok 检测 TikTok 解锁区域
func detectTikTok(ctx context.Context, env *SharedEnv) Result {
	cli := env.NewClient(5)
	code, body, finalURL, err := doRequestRead(ctx, cli, http.MethodGet, "https://www.tiktok.com/explore", nil, nil, 512*1024)
	if err != nil {
		return fmtErr(err)
	}
	lower := strings.ToLower(string(body))
	lowerURL := strings.ToLower(finalURL)
	if code != http.StatusOK || strings.Contains(lowerURL, "/login") ||
		strings.Contains(lower, "access denied") || strings.Contains(lower, "verify to continue") ||
		strings.Contains(lower, "cf_chl") || strings.Contains(lower, "just a moment") {
		return fmtErrReason("challenge", fmt.Errorf("TikTok 响应受限或需要验证，无法确认可用性"))
	}
	if m := reTikTokRegion.FindSubmatch(body); len(m) > 1 {
		reg := string(m[1])
		if reg == "CN" || reg == "HK" || reg == "IN" {
			return fmtErrReason("insufficient_evidence", fmt.Errorf("TikTok 地区 %s 需进一步确认，地区码不构成限制证据", reg))
		}
		return fmtUnlocked(reg)
	}
	// trace 只提供边缘地区，不足以证明 TikTok 内容可用。
	return fmtErrReason("insufficient_evidence", fmt.Errorf("TikTok 页面没有有效地区证据"))
}

var reSpotifyLocPath = regexp.MustCompile(`spotify\.com/([a-z]{2})(?:-[a-z]+)?/(?:premium|signup)`)

// detectSpotify 检测 Spotify 订阅服务区域与可用性（优先解析 /premium/ 302 边缘市场路由与 sp_m Cookie）
func detectSpotify(ctx context.Context, env *SharedEnv) Result {
	noRedirCli := &http.Client{
		Transport: env.BaseTransport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://www.spotify.com/premium/", nil)
	if err == nil {
		req.Header.Set("User-Agent", defaultDesktopUA)
		if resp, doErr := noRedirCli.Do(req); doErr == nil {
			loc := strings.ToLower(resp.Header.Get("Location"))
			cookies := resp.Cookies()
			_ = resp.Body.Close()

			if strings.Contains(loc, "why-not-available") || strings.Contains(loc, "unavailable") {
				return fmtLocked()
			}
			if resp.StatusCode >= 400 {
				return fmtErr(fmt.Errorf("Spotify HTTP %d，无法确认可用性", resp.StatusCode))
			}
			for _, c := range cookies {
				if c.Name == "sp_m" && len(c.Value) == 2 {
					market := strings.ToUpper(c.Value)
					if market == "CN" || market == "RU" || market == "INT" {
						return fmtLocked()
					}
					return fmtUnlocked(market)
				}
			}
			if m := reSpotifyLocPath.FindStringSubmatch(loc); len(m) > 1 {
				market := strings.ToUpper(m[1])
				if market != "CN" && market != "RU" && market != "IN" {
					return fmtUnlocked(market)
				}
				if market == "IN" {
					return fmtUnlocked("IN")
				}
				return fmtLocked()
			}
		} else {
			return fmtErr(doErr)
		}
	}

	cli := env.NewClient(5)
	code, body, finalURL, err := doRequestRead(ctx, cli, http.MethodGet, "https://www.spotify.com/premium/", nil, nil, 128*1024)
	if err != nil {
		return fmtErr(err)
	}
	lowerURL := strings.ToLower(finalURL)
	if strings.Contains(lowerURL, "why-not-available") {
		return fmtLocked()
	}
	if code >= 400 {
		return fmtErr(fmt.Errorf("Spotify HTTP %d，无法确认可用性", code))
	}
	if m := reSpotifyLocPath.FindStringSubmatch(lowerURL); len(m) > 1 {
		c := strings.ToUpper(m[1])
		if c != "CN" && c != "RU" {
			return fmtUnlocked(c)
		}
	}
	if m := reSpotifyCountry.FindSubmatch(body); len(m) > 1 {
		c := string(m[1])
		if c != "CN" && c != "RU" {
			return fmtUnlocked(c)
		}
	}
	return fmtErr(fmt.Errorf("Spotify 页面缺少有效地区证据"))
}
