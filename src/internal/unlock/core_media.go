package unlock

import (
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/goccy/go-json"
)

var (
	reNetflixLocalePath = regexp.MustCompile(`netflix\.com/([a-zA-Z]{2})(?:-[a-zA-Z]+)?/title/`)
	reNetflixReqCountry = regexp.MustCompile(`"requestCountry"\s*:\s*\{[^}]*"id"\s*:\s*"([A-Za-z]{2})"`)
	reNetflixCountryID  = regexp.MustCompile(`"countryCode"\s*:\s*"([A-Za-z]{2})"`)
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

// detectNetflix 以公开影片页面为证据判断可用性，不代表实际登录与播放一定成功。
// 判定分级（探针均为公开标题页，证据强度递减）：
//   - 任一授权影片（70143836/81280792）页面证据成立 → 解锁；
//   - 授权影片均明确不可用（404 错误页/nsez-403），但自制剧标题（80197526/80018499）证据成立 → √(仅自制)；
//   - 全部探针均返回明确地区阻断标记（nsez-403）→ 明确限制；
//   - 其余（证据互相矛盾或不足）→ 未知，不冒充限制或解锁。
func detectNetflix(ctx context.Context, env *SharedEnv) Result {
	cli := env.NewClient(5)
	type titleProbe struct {
		id       string
		status   int
		region   string
		licensed bool
		err      error
	}
	probes := make([]titleProbe, 0, 4)
	run := func(id string) titleProbe {
		code, region, licensed, err := probeNetflixTitle(ctx, cli, "https://www.netflix.com/title/"+id)
		p := titleProbe{id: id, status: code, region: region, licensed: licensed, err: err}
		probes = append(probes, p)
		return p
	}
	summary := func() string {
		parts := make([]string, 0, len(probes))
		for _, p := range probes {
			parts = append(parts, p.id+": "+netflixProbeReason(p.status, p.err))
		}
		return strings.Join(parts, "; ")
	}
	definiteNegative := func(p titleProbe) bool {
		return p.err == nil && (p.status == http.StatusForbidden || p.status == http.StatusNotFound)
	}

	first := run("70143836")
	if first.err == nil && first.status == http.StatusOK {
		return Result{Status: StatusUnlocked, Region: first.region, Evidence: netflixLicensedEvidence(first.licensed)}
	}
	second := run("81280792")
	if second.err == nil && second.status == http.StatusOK {
		return Result{Status: StatusUnlocked, Region: second.region, Evidence: netflixLicensedEvidence(second.licensed)}
	}
	if definiteNegative(first) && definiteNegative(second) {
		selfMade := run("80197526")
		if selfMade.err == nil && selfMade.status == http.StatusOK {
			return Result{Status: StatusUnlocked, Region: selfMade.region, Note: "仅自制", Evidence: "授权影片不可用，但自制剧标题 80197526 证据成立", Reason: "netflix_originals_only"}
		}
		area := run("80018499")
		if area.err == nil && area.status == http.StatusOK {
			return Result{Status: StatusUnlocked, Region: area.region, Note: "仅自制", Evidence: "授权影片不可用，但标题 80018499 证据成立", Reason: "netflix_originals_only"}
		}
		if selfMade.status == http.StatusForbidden && area.status == http.StatusForbidden {
			return Result{Status: StatusLocked, Evidence: "全部探针标题均返回地区阻断标记", Reason: "netflix_geo_blocked"}
		}
	}
	return Result{Status: StatusError, Err: fmt.Errorf("Netflix 影片页面证据不足 (%s)", summary())}
}

func netflixLicensedEvidence(licensed bool) string {
	if licensed {
		return "授权影片页面含可播内容标记"
	}
	return "授权影片页面证据成立"
}

func netflixProbeReason(code int, err error) string {
	if err != nil {
		return err.Error()
	}
	return fmt.Sprintf("HTTP %d", code)
}

func probeNetflixTitle(ctx context.Context, cli *http.Client, titleURL string) (status int, region string, licensed bool, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, titleURL, nil)
	if err != nil {
		return 0, "", false, err
	}
	req.Header.Set("User-Agent", defaultDesktopUA)
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")

	resp, err := cli.Do(req)
	if err != nil {
		return 0, "", false, err
	}
	defer resp.Body.Close()

	origHeader := resp.Header.Get("X-Originating-Url")
	finalURL := ""
	if resp.Request != nil && resp.Request.URL != nil {
		finalURL = resp.Request.URL.String()
	}

	u, parseErr := url.Parse(finalURL)
	if parseErr != nil || !strings.EqualFold(u.Hostname(), "www.netflix.com") {
		return 0, "", false, fmt.Errorf("Netflix 重定向到其他站点，无法确认可用性")
	}

	region = parseNetflixRegionURL(origHeader)
	if region == "" {
		region = parseNetflixRegionURL(finalURL)
	}

	// 实测错误特征可能出现在 128 KiB 之后；限量读取并明确识别截断和读取失败。
	const maxNetflixBody = 4 * 1024 * 1024
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxNetflixBody+1))
	if readErr != nil {
		return 0, region, false, fmt.Errorf("Netflix 响应读取失败: %w", readErr)
	}
	truncated := len(body) > maxNetflixBody
	if truncated {
		body = body[:maxNetflixBody]
	}
	lower := strings.ToLower(string(body))

	if region == "" {
		if m := reNetflixReqCountry.FindSubmatch(body); len(m) > 1 {
			region = strings.ToUpper(string(m[1]))
		} else if m := reNetflixCountryID.FindSubmatch(body); len(m) > 1 {
			region = strings.ToUpper(string(m[1]))
		}
	}

	if strings.Contains(lower, "cf_chl") || strings.Contains(lower, "just a moment") {
		return 0, region, false, fmt.Errorf("Netflix 返回验证页，无法确认可用性")
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNotFound && resp.StatusCode != http.StatusForbidden {
		return 0, region, false, fmt.Errorf("Netflix 接口 HTTP %d，无法确认可用性", resp.StatusCode)
	}
	if strings.Contains(lower, "nsez-403") {
		return http.StatusForbidden, region, false, nil
	}
	if strings.Contains(lower, "oh no!") || strings.Contains(lower, "page-404") {
		return http.StatusNotFound, region, false, nil
	}
	if resp.StatusCode == http.StatusOK {
		if len(body) == 0 {
			return 0, region, false, fmt.Errorf("Netflix 响应不完整，无法确认可用性")
		}
		id := titleURL[strings.LastIndex(titleURL, "/")+1:]
		if !strings.Contains(lower, "og:title") || !strings.Contains(lower, strings.ToLower(id)) {
			if truncated {
				return 0, region, false, fmt.Errorf("Netflix 响应不完整且缺少有效证据")
			}
			return 0, region, false, fmt.Errorf("Netflix 影片页面缺少有效证据")
		}
		// 证据已在读取范围内成立时，不因响应被截断而丢弃；截断只影响授权标记的完整性。
		// 授权内容标记（参考 UnlockTests 的判定特征，Apache-2.0）：页面存在可播剧集/视频标记时证据更强。
		licensed = strings.Contains(lower, `property="og:video"`) || strings.Contains(lower, `data-uia="episodes"`) || strings.Contains(lower, "playablevideo")
		return resp.StatusCode, region, licensed, nil
	}
	if resp.StatusCode == http.StatusNotFound {
		return http.StatusNotFound, region, false, nil
	}
	return 0, region, false, fmt.Errorf("Netflix 接口 HTTP %d，无法确认可用性", resp.StatusCode)
}

func parseNetflixRegionURL(u string) string {
	if u == "" {
		return ""
	}
	if m := reNetflixLocalePath.FindStringSubmatch(u); len(m) > 1 {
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
