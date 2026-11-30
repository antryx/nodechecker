package unlock

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"
)

var (
	reNetflixLocalePath = regexp.MustCompile(`netflix\.com/([a-zA-Z]{2})(?:-[a-zA-Z]+)?/title/`)
	reNetflixReqCountry = regexp.MustCompile(`"requestCountry"\s*:\s*\{[^}]*"id"\s*:\s*"([A-Za-z]{2})"`)
	reNetflixCountryID  = regexp.MustCompile(`"countryCode"\s*:\s*"([A-Za-z]{2})"`)
	reYouTubeGL         = regexp.MustCompile(`"INNERTUBE_CONTEXT_GL"\s*:\s*"([A-Z]{2})"`)
	reTikTokRegion      = regexp.MustCompile(`"region"\s*:\s*"([A-Z]{2})"`)
	reSpotifyCountry    = regexp.MustCompile(`"country"\s*:\s*"([A-Z]{2})"`)
	reSteamCurrency     = regexp.MustCompile(`<meta itemprop="priceCurrency" content="([A-Z]{3})"`)
	reGooglePlayCountry = regexp.MustCompile(`"([A-Z]{2})","[a-z]{2}_[A-Z]{2}"`)
	reYTCdnIATA         = regexp.MustCompile(`=>\s*([a-zA-Z]{3})`)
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
	Register(PlatformDef{
		ID:         "steam",
		ColumnName: "Steam",
		Category:   "Global",
		Detect:     detectSteam,
	})
	Register(PlatformDef{
		ID:         "youtube_cdn",
		ColumnName: "YouTube_CDN",
		Category:   "Global",
		Detect:     detectYouTubeCDN,
	})
	Register(PlatformDef{
		ID:         "google_play",
		ColumnName: "GooglePlay",
		Category:   "Global",
		Detect:     detectGooglePlay,
	})
}

// detectNetflix uses public title pages as evidence, not a playback guarantee.
func detectNetflix(ctx context.Context, env *SharedEnv) Result {
	cli := env.NewClient(10*time.Second, 5)
	code1, region1, err1 := probeNetflixTitle(ctx, cli, "https://www.netflix.com/title/70143836")
	if err1 == nil && code1 == http.StatusOK {
		return fmtUnlocked(region1)
	}
	if err1 == nil && code1 == http.StatusForbidden {
		return fmtLocked()
	}
	code2, region2, err2 := probeNetflixTitle(ctx, cli, "https://www.netflix.com/title/81280792")
	if err2 == nil && code2 == http.StatusForbidden {
		return fmtLocked()
	}
	// A second licensed title is not proof of an originals-only catalogue.
	if err2 == nil && code2 == http.StatusOK {
		return fmtUnlocked(region2)
	}
	return fmtErr(fmt.Errorf("Netflix 影片页面证据不足 (70143836: %s; 81280792: %s)", netflixProbeReason(code1, err1), netflixProbeReason(code2, err2)))
}

func netflixProbeReason(code int, err error) string {
	if err != nil {
		return err.Error()
	}
	return fmt.Sprintf("HTTP %d", code)
}

func probeNetflixTitle(ctx context.Context, cli *http.Client, titleURL string) (status int, region string, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, titleURL, nil)
	if err != nil {
		return 0, "", err
	}
	req.Header.Set("User-Agent", defaultDesktopUA)
	req.Header.Set("Accept-Language", "en-US,en;q=0.9")

	resp, err := cli.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()

	origHeader := resp.Header.Get("X-Originating-Url")
	finalURL := ""
	if resp.Request != nil && resp.Request.URL != nil {
		finalURL = resp.Request.URL.String()
	}

	region = parseNetflixRegionURL(origHeader)
	if region == "" {
		region = parseNetflixRegionURL(finalURL)
	}

	// 实测错误特征可能出现在 128 KiB 之后；限量读取并明确识别截断和读取失败。
	const maxNetflixBody = 2 * 1024 * 1024
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxNetflixBody+1))
	if readErr != nil {
		return 0, region, fmt.Errorf("Netflix 响应读取失败: %w", readErr)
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
		return 0, region, fmt.Errorf("Netflix 返回验证页，无法确认可用性")
	}
	if strings.Contains(lower, "nsez-403") {
		return http.StatusForbidden, region, nil
	}
	if strings.Contains(lower, "oh no!") || strings.Contains(lower, "page-404") {
		return http.StatusNotFound, region, nil
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNotFound {
		return 0, region, fmt.Errorf("Netflix 接口 HTTP %d，无法确认可用性", resp.StatusCode)
	}
	if resp.StatusCode == http.StatusOK && (truncated || len(body) == 0) {
		return 0, region, fmt.Errorf("Netflix 响应不完整，无法确认可用性")
	}
	if resp.StatusCode == http.StatusOK {
		id := titleURL[strings.LastIndex(titleURL, "/")+1:]
		if !strings.Contains(lower, "og:title") || !strings.Contains(lower, strings.ToLower(id)) || strings.Contains(lower, "cf_chl") || strings.Contains(lower, "just a moment") {
			return 0, region, fmt.Errorf("Netflix 影片页面缺少有效证据")
		}
	}
	return resp.StatusCode, region, nil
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

// Disney's anonymous device flow reports network-side location support. It does
// not verify an account, subscription, entitlement or playback.
func detectDisney(ctx context.Context, env *SharedEnv) Result {
	const auth = "Bearer ZGlzbmV5JmJyb3dzZXImMS4wLjA.Cu56AgSfBTDag5NiRA81oLHkDZfu5L3CKadnefEAY84"
	const base = "https://disney.api.edge.bamgrid.com"
	cli := env.NewClient(10*time.Second, 5)
	headers := map[string]string{"Authorization": auth, "Content-Type": "application/json"}
	code, body, _, err := doRequestRead(ctx, cli, http.MethodPost, base+"/devices", headers, strings.NewReader(`{"deviceFamily":"browser","applicationRuntime":"chrome","deviceProfile":"windows","attributes":{}}`), 256*1024)
	if err != nil {
		return fmtErr(err)
	}
	if strings.Contains(strings.ToLower(string(body)), "forbidden-location") {
		return fmtLocked()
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
	if strings.Contains(strings.ToLower(string(body)), "forbidden-location") {
		return fmtLocked()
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
	if strings.Contains(strings.ToLower(string(body)), "forbidden-location") {
		return fmtLocked()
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
		return fmtLocked()
	}
	return fmtUnlocked(strings.ToUpper(response.Extensions.SDK.Session.Location.Country))
}

// detectYouTube 检测 YouTube 可用性、送中情况及 Premium 会员区域（复用并校准 2026 页面体积）
func detectYouTube(ctx context.Context, env *SharedEnv) Result {
	cli := env.NewClient(12*time.Second, 5)
	headers := map[string]string{
		"Accept-Language": "en-US,en;q=0.9",
		"Cookie":          "YSC=BiCUU3-5Gdk; CONSENT=YES+cb.20220301-11-p0.en+FX+700; GPS=1",
	}
	// YouTube Premium 完整 HTML 约 1.0~1.2MB，关键词位于 840KB~920KB 处，上限需设为 1.6MB
	code, body, finalURL, err := doRequestRead(ctx, cli, http.MethodGet, "https://www.youtube.com/premium", headers, nil, 1600*1024)
	if err != nil {
		return fmtErr(err)
	}
	if code != http.StatusOK {
		return fmtErr(fmt.Errorf("YouTube HTTP %d，无法判断地区限制", code))
	}

	bodyStr := string(body)
	lowerBody := strings.ToLower(bodyStr)
	if strings.Contains(lowerBody, "cf_chl") || strings.Contains(lowerBody, "just a moment") {
		return fmtErr(fmt.Errorf("YouTube 返回验证页，无法确认可用性"))
	}
	if strings.Contains(finalURL, "www.google.cn") || strings.Contains(bodyStr, "www.google.cn") {
		return fmtLocked()
	}

	isPremium := strings.Contains(bodyStr, "ad-free") ||
		strings.Contains(bodyStr, "YouTube and YouTube Music ad-free") ||
		strings.Contains(bodyStr, "Get YouTube Premium") ||
		strings.Contains(bodyStr, "Try it free") ||
		strings.Contains(bodyStr, "YouTube Premium")
	isNotAvailable := strings.Contains(bodyStr, "YouTube Premium is not available in your country") ||
		strings.Contains(bodyStr, "not available in your country")

	region := ""
	if m := reYouTubeGL.FindSubmatch(body); len(m) > 1 {
		region = string(m[1])
	}
	if region == "CN" {
		return fmtLocked()
	}

	if isNotAvailable || !isPremium {
		if gCountry := env.GetGoogleCountry(ctx); gCountry != "" {
			if gCountry == "CN" {
				return fmtLocked()
			}
			if region == "" {
				region = gCountry
			}
		}
		if region != "" {
			return Result{Status: StatusUnlocked, Region: region, Note: "无会员"}
		}
		return fmtErr(fmt.Errorf("YouTube 页面缺少可用性证据"))
	}

	if region == "" {
		region = env.GetGoogleCountry(ctx)
	}
	return fmtUnlocked(region)
}

// detectTikTok 检测 TikTok 解锁区域
func detectTikTok(ctx context.Context, env *SharedEnv) Result {
	cli := env.NewClient(10*time.Second, 5)
	code, body, finalURL, err := doRequestRead(ctx, cli, http.MethodGet, "https://www.tiktok.com/explore", nil, nil, 512*1024)
	if err != nil {
		return fmtErr(err)
	}
	lower := strings.ToLower(string(body))
	lowerURL := strings.ToLower(finalURL)
	if code != http.StatusOK || strings.Contains(lowerURL, "/login") ||
		strings.Contains(lower, "access denied") || strings.Contains(lower, "verify to continue") ||
		strings.Contains(lower, "cf_chl") || strings.Contains(lower, "just a moment") {
		return fmtErr(fmt.Errorf("TikTok 响应受限或需要验证，无法确认可用性"))
	}
	if m := reTikTokRegion.FindSubmatch(body); len(m) > 1 {
		reg := string(m[1])
		if reg == "CN" || reg == "HK" || reg == "IN" {
			return fmtErr(fmt.Errorf("TikTok 地区 %s 需进一步确认，地区码不构成限制证据", reg))
		}
		return fmtUnlocked(reg)
	}
	// trace 只提供边缘地区，不足以证明 TikTok 内容可用。
	return fmtErr(fmt.Errorf("TikTok 页面没有有效地区证据"))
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

	cli := env.NewClient(10*time.Second, 5)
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

// detectSteam 检测 Steam 商店定价货币/地区
func detectSteam(ctx context.Context, env *SharedEnv) Result {
	cli := env.NewClient(10*time.Second, 5)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://store.steampowered.com/app/761830", nil)
	if err != nil {
		return fmtErr(fmt.Errorf("Steam 响应缺少有效商店证据"))
	}
	req.Header.Set("User-Agent", defaultDesktopUA)
	resp, err := cli.Do(req)
	if err != nil {
		return fmtErr(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmtErr(fmt.Errorf("Steam HTTP %d，无法确认可用性", resp.StatusCode))
	}

	for _, c := range resp.Cookies() {
		if c.Name == "steamCountry" && len(c.Value) >= 2 {
			country := strings.ToUpper(c.Value[:2])
			return fmtUnlocked(country)
		}
	}

	var buf bytes.Buffer
	_, _ = buf.ReadFrom(http.MaxBytesReader(nil, resp.Body, 256*1024))
	if m := reSteamCurrency.FindSubmatch(buf.Bytes()); len(m) > 1 {
		return fmtUnlocked(string(m[1]))
	}
	return fmtErr(fmt.Errorf("Steam 响应缺少有效商店证据"))
}

// detectYouTubeCDN 检测 YouTube 视频缓存节点归属（IATA 机场码）
func detectYouTubeCDN(ctx context.Context, env *SharedEnv) Result {
	cli := env.NewClient(10*time.Second, 5)
	code, body, _, err := doRequestRead(ctx, cli, http.MethodGet, "https://redirector.googlevideo.com/report_mapping", nil, nil, 8*1024)
	if err != nil {
		return fmtErr(err)
	}
	if code != http.StatusOK {
		return fmtErr(fmt.Errorf("YouTube CDN HTTP %d，无法判断地区限制", code))
	}
	if m := reYTCdnIATA.FindSubmatch(body); len(m) > 1 {
		return fmtUnlocked(string(m[1]))
	}
	line := strings.TrimSpace(strings.Split(string(body), "\n")[0])
	if idx := strings.Index(line, "=>"); idx >= 0 {
		rhs := strings.TrimSpace(line[idx+2:])
		if fields := strings.Fields(rhs); len(fields) > 0 {
			return fmtUnlocked(fields[0])
		}
	}
	return fmtErr(fmt.Errorf("YouTube CDN 响应缺少节点信息"))
}

// detectGooglePlay 检测 Google Play 商店识别地区
func detectGooglePlay(ctx context.Context, env *SharedEnv) Result {
	cli := env.NewClient(10*time.Second, 5)
	code, body, _, err := doRequestRead(ctx, cli, http.MethodGet, "https://play.google.com/store/games", nil, nil, 512*1024)
	if err != nil {
		return fmtErr(err)
	}
	if code != http.StatusOK {
		return fmtErr(fmt.Errorf("Google Play HTTP %d，无法判断地区限制", code))
	}
	if m := reGooglePlayCountry.FindSubmatch(body); len(m) > 1 {
		reg := string(m[1])
		if reg != "CN" {
			return fmtUnlocked(reg)
		}
	}
	if g := env.GetGoogleCountry(ctx); g != "" && g != "CN" {
		return fmtUnlocked(g)
	}
	return fmtErr(fmt.Errorf("Google Play 页面缺少有效地区证据"))
}
