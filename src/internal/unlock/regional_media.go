package unlock

import (
	"context"
	"crypto/md5"
	"encoding/hex"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/goccy/go-json"
)

var (
	rePrimeTerritory = regexp.MustCompile(`"currentTerritory"\s*:\s*"([A-Z]{2})"`)
	reHBOMaxLocale   = regexp.MustCompile(`max\.com/([a-z]{2})/`)
	reRadikoArea     = regexp.MustCompile(`class="([A-Z0-9]+)"`)
)

func init() {
	// ================= 大陆 / 港 / 澳 / 台 区域流媒体 =================
	Register(PlatformDef{ID: "bilibili_cn", ColumnName: "B站大陆", Category: "CN/HK/TW", Detect: detectBilibiliCN})
	Register(PlatformDef{ID: "bilibili_hkmctw", ColumnName: "B站港澳台", Category: "CN/HK/TW", Detect: detectBilibiliHKMCTW})
	Register(PlatformDef{ID: "bilibili_tw", ColumnName: "B站台湾", Category: "CN/HK/TW", Detect: detectBilibiliTW})
	Register(PlatformDef{ID: "bahamut", ColumnName: "巴哈姆特", Category: "CN/HK/TW", Detect: detectBahamut})
	Register(PlatformDef{ID: "kktv", ColumnName: "KKTV", Category: "CN/HK/TW", Detect: detectKKTV})
	Register(PlatformDef{ID: "hamivideo", ColumnName: "HamiVideo", Category: "CN/HK/TW", Detect: detectHamiVideo})
	Register(PlatformDef{ID: "linetv", ColumnName: "LINE_TV", Category: "CN/HK/TW", Detect: detectLineTV})
	Register(PlatformDef{ID: "4gtv", ColumnName: "4GTV", Category: "CN/HK/TW", Detect: detect4GTV})
	Register(PlatformDef{ID: "catchplay", ColumnName: "Catchplay+", Category: "CN/HK/TW", Detect: detectCatchplay})
	Register(PlatformDef{ID: "tvb", ColumnName: "TVB", Category: "CN/HK/TW", Detect: detectTVB})
	Register(PlatformDef{ID: "viu", ColumnName: "Viu", Category: "CN/HK/TW", Detect: detectViu})
	Register(PlatformDef{ID: "hbogo_asia", ColumnName: "HBOGoAsia", Category: "CN/HK/TW", Detect: detectHBOGoAsia})

	// ================= 日本区流媒体 =================
	Register(PlatformDef{ID: "abema", ColumnName: "Abema", Category: "JP", Detect: detectAbema})
	Register(PlatformDef{ID: "dmm", ColumnName: "DMM", Category: "JP", Detect: detectDMM})
	Register(PlatformDef{ID: "unext", ColumnName: "U-NEXT", Category: "JP", Detect: detectUNext})
	Register(PlatformDef{ID: "tver", ColumnName: "TVer", Category: "JP", Detect: detectTVer})
	Register(PlatformDef{ID: "telasa", ColumnName: "Telasa", Category: "JP", Detect: detectTelasa})
	Register(PlatformDef{ID: "radiko", ColumnName: "Radiko", Category: "JP", Detect: detectRadiko})

	// ================= 欧美及全球流媒体 =================
	Register(PlatformDef{ID: "hbomax", ColumnName: "HBO_Max", Category: "US/Global", Detect: detectHBOMax})
	Register(PlatformDef{ID: "hulu", ColumnName: "Hulu", Category: "US/Global", Detect: detectHulu})
	Register(PlatformDef{ID: "prime_video", ColumnName: "PrimeVideo", Category: "US/Global", Detect: detectPrimeVideo})
	Register(PlatformDef{ID: "paramount", ColumnName: "Paramount+", Category: "US/Global", Detect: detectParamount})
	Register(PlatformDef{ID: "discovery", ColumnName: "Discovery+", Category: "US/Global", Detect: detectDiscovery})
	Register(PlatformDef{ID: "peacock", ColumnName: "Peacock", Category: "US/Global", Detect: detectPeacock})
	Register(PlatformDef{ID: "dazn", ColumnName: "DAZN", Category: "US/Global", Detect: detectDAZN})
	Register(PlatformDef{ID: "espn", ColumnName: "ESPN+", Category: "US/Global", Detect: detectESPN})
	Register(PlatformDef{ID: "hotstar", ColumnName: "Hotstar", Category: "US/Global", Detect: detectHotstar})
}

// regionalRequest treats a generic HTTP error or challenge as inconclusive.
// Region-specific restriction evidence is evaluated by each detector afterwards.
func regionalRequest(ctx context.Context, client *http.Client, method, targetURL string, headers map[string]string, body io.Reader, maxBytes int64) (int, []byte, string, error) {
	code, data, finalURL, err := doRequestRead(ctx, client, method, targetURL, headers, body, maxBytes)
	if err != nil {
		return code, data, finalURL, err
	}
	lower := strings.ToLower(string(data))
	if code >= 400 || strings.Contains(lower, "cf_chl_") || strings.Contains(lower, "just a moment") {
		return code, nil, finalURL, fmt.Errorf("地区媒体接口 HTTP %d 或验证页，无法确认可用性", code)
	}
	return code, data, finalURL, nil
}

func randomBiliSession() string {
	raw := fmt.Sprintf("%d-%d", time.Now().UnixNano(), rand.Uint64())
	sum := md5.Sum([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func probeBilibiliBangumi(ctx context.Context, env *SharedEnv, epID, cid, defaultRegion string) Result {
	cli := env.NewClient(10*time.Second, 5)
	apiURL := fmt.Sprintf(
		"https://api.bilibili.com/pgc/player/web/playurl?avid=0&cid=%s&qn=0&type=&otype=json&ep_id=%s&fourk=1&fnver=0&fnval=16&session=%s",
		cid, epID, randomBiliSession(),
	)
	code, body, _, err := regionalRequest(ctx, cli, http.MethodGet, apiURL, nil, nil, 32*1024)
	if err != nil {
		return fmtErr(err)
	}
	if code != http.StatusOK {
		return fmtErr(fmt.Errorf("Bilibili HTTP %d，无法判断地区限制", code))
	}
	var res struct {
		Code *int `json:"code"`
	}
	if json.Unmarshal(body, &res) == nil && res.Code != nil && *res.Code == 0 {
		return fmtUnlocked(defaultRegion)
	}
	return fmtErr(fmt.Errorf("响应缺少明确地区限制证据"))
}

// B站大陆限定番剧 (ep_id=307247 / cid=142717393)
func detectBilibiliCN(ctx context.Context, env *SharedEnv) Result {
	return probeBilibiliBangumi(ctx, env, "307247", "142717393", "CN")
}

// B站港澳台限定番剧 (ep_id=183799 / cid=32116299)
func detectBilibiliHKMCTW(ctx context.Context, env *SharedEnv) Result {
	reg := env.LandingCountry
	if reg != "HK" && reg != "MO" && reg != "TW" {
		reg = "HK/MO/TW"
	}
	return probeBilibiliBangumi(ctx, env, "183799", "32116299", reg)
}

// B站仅限台湾地区番剧 (ep_id=285145 / cid=120453316)
func detectBilibiliTW(ctx context.Context, env *SharedEnv) Result {
	return probeBilibiliBangumi(ctx, env, "285145", "120453316", "TW")
}

// 巴哈姆特动画疯 (ani.gamer.com.tw)
func detectBahamut(ctx context.Context, env *SharedEnv) Result {
	cli := env.NewClient(10*time.Second, 5)
	_, devBody, _, err := regionalRequest(ctx, cli, http.MethodGet, "https://ani.gamer.com.tw/ajax/getdeviceid.php", nil, nil, 16*1024)
	if err != nil {
		return fmtErr(err)
	}
	var dev struct {
		DeviceID string `json:"deviceid"`
	}
	if json.Unmarshal(devBody, &dev) != nil || dev.DeviceID == "" {
		return fmtErr(fmt.Errorf("响应缺少明确地区限制证据"))
	}

	tokURL := fmt.Sprintf("https://ani.gamer.com.tw/ajax/token.php?adID=89422&sn=14667&device=%s", dev.DeviceID)
	_, tokBody, _, err2 := regionalRequest(ctx, cli, http.MethodGet, tokURL, nil, nil, 16*1024)
	if err2 != nil {
		return fmtErr(err2)
	}
	if strings.Contains(string(tokBody), "animeSn") {
		reg := env.LandingCountry
		if reg != "HK" && reg != "MO" {
			reg = "TW"
		}
		return fmtUnlocked(reg)
	}
	return fmtErr(fmt.Errorf("响应缺少明确地区限制证据"))
}

// KKTV 台湾
func detectKKTV(ctx context.Context, env *SharedEnv) Result {
	cli := env.NewClient(10*time.Second, 5)
	code, body, _, err := regionalRequest(ctx, cli, http.MethodGet, "https://api.kktv.me/v3/ipcheck", nil, nil, 16*1024)
	if err != nil {
		return fmtErr(err)
	}
	if code == http.StatusOK {
		var res struct {
			Data struct {
				Country   string `json:"country"`
				IsAllowed *bool  `json:"is_allowed"`
			} `json:"data"`
		}
		if json.Unmarshal(body, &res) == nil && res.Data.IsAllowed != nil {
			if !*res.Data.IsAllowed {
				return fmtLocked()
			}
			c := res.Data.Country
			if c == "" {
				c = "TW"
			}
			return fmtUnlocked(c)
		}
	}
	return fmtErr(fmt.Errorf("响应缺少明确地区限制证据"))
}

// HamiVideo 中华电信台湾
func detectHamiVideo(ctx context.Context, env *SharedEnv) Result {
	cli := env.NewClient(10*time.Second, 5)
	code, body, _, err := regionalRequest(
		ctx,
		cli,
		http.MethodGet,
		"https://hamivideo.hinet.net/api/play.do?id=OTT_VOD_0000024940&freeProduct=1",
		nil,
		nil,
		32*1024,
	)
	if err != nil {
		return fmtErr(err)
	}
	if code == http.StatusOK && strings.Contains(string(body), "06001-107") {
		return fmtUnlocked("TW")
	}
	return fmtErr(fmt.Errorf("响应缺少明确地区限制证据"))
}

// LINE TV 台湾
func detectLineTV(ctx context.Context, env *SharedEnv) Result {
	cli := env.NewClient(10*time.Second, 5)
	code, body, _, err := regionalRequest(
		ctx,
		cli,
		http.MethodGet,
		"https://www.linetv.tw/api/part/11829/eps/1/part?chocomemberId=",
		nil,
		nil,
		32*1024,
	)
	if err != nil {
		return fmtErr(err)
	}
	if code == http.StatusOK && strings.Contains(string(body), "epsInfo") {
		return fmtUnlocked("TW")
	}
	return fmtErr(fmt.Errorf("响应缺少明确地区限制证据"))
}

// 4GTV 四季线上影视（台湾）
func detect4GTV(ctx context.Context, env *SharedEnv) Result {
	cli := env.NewClient(10*time.Second, 5)
	payload := `value=D33jXJ0JVFkBqV%2BZSi1mhPltbejAb1bD13931%2B2f9999999`
	code, body, _, err := regionalRequest(
		ctx,
		cli,
		http.MethodPost,
		"https://api2.4gtv.tv/Vod/GetVodUrl3",
		map[string]string{"Content-Type": "application/x-www-form-urlencoded"},
		strings.NewReader(payload),
		16*1024,
	)
	if err != nil {
		return fmtErr(err)
	}
	if code == http.StatusOK && strings.Contains(string(body), `"Success":true`) {
		return fmtUnlocked("TW")
	}
	return fmtErr(fmt.Errorf("响应缺少明确地区限制证据"))
}

// Catchplay+ (TW / ID / SG)
func detectCatchplay(ctx context.Context, env *SharedEnv) Result {
	cli := env.NewClient(10*time.Second, 5)
	code, body, _, err := regionalRequest(
		ctx,
		cli,
		http.MethodGet,
		"https://sunapi.catchplay.com/geo",
		map[string]string{"Authorization": "Basic NTQ3MzM0NDgtYTU3Yi00MjU2LWE4MTEtMzdlYzNkNjJmM2E0Ok90QzR3elJRR2hLQW1sSDc="},
		nil,
		16*1024,
	)
	if err != nil {
		return fmtErr(err)
	}
	if code == http.StatusOK {
		var res struct {
			Code       string `json:"code"`
			IsoCountry string `json:"isoAlpha2"`
		}
		if json.Unmarshal(body, &res) == nil && res.Code == "0" && res.IsoCountry != "" {
			if res.IsoCountry == "TW" || res.IsoCountry == "SG" || res.IsoCountry == "ID" {
				return fmtUnlocked(res.IsoCountry)
			}
		}
	}
	return fmtErr(fmt.Errorf("响应缺少明确地区限制证据"))
}

// myTV SUPER / TVB 香港
func detectTVB(ctx context.Context, env *SharedEnv) Result {
	cli := env.NewClient(10*time.Second, 5)
	code, body, _, err := regionalRequest(
		ctx,
		cli,
		http.MethodGet,
		"https://www.mytvsuper.com/api/auth/getSession/self/",
		nil,
		nil,
		16*1024,
	)
	if err != nil {
		return fmtErr(err)
	}
	if code == http.StatusOK {
		var res struct {
			Region int `json:"region"`
		}
		if json.Unmarshal(body, &res) == nil && res.Region == 1 {
			return fmtUnlocked("HK")
		}
	}
	return fmtErr(fmt.Errorf("响应缺少明确地区限制证据"))
}

// Viu 亚洲流媒体 (HK / SG / MY / TH / PH / ID 等)
func detectViu(ctx context.Context, env *SharedEnv) Result {
	cli := env.NewClient(10*time.Second, 5)
	code, _, finalURL, err := regionalRequest(
		ctx,
		cli,
		http.MethodGet,
		"https://www.viu.com/",
		nil,
		nil,
		64*1024,
	)
	if err != nil {
		return fmtErr(err)
	}
	lower := strings.ToLower(finalURL)
	if code >= 400 || strings.Contains(lower, "no-service") {
		return fmtLocked()
	}
	if strings.Contains(lower, "/ott/") {
		parts := strings.Split(lower, "/ott/")
		if len(parts) > 1 {
			seg := strings.Split(parts[1], "/")[0]
			if len(seg) == 2 {
				return fmtUnlocked(seg)
			}
		}
	}
	return fmtErr(fmt.Errorf("响应缺少明确地区限制证据"))
}

// HBO Go Asia
func detectHBOGoAsia(ctx context.Context, env *SharedEnv) Result {
	cli := env.NewClient(10*time.Second, 5)
	code, body, finalURL, err := regionalRequest(
		ctx,
		cli,
		http.MethodGet,
		"https://www.hbogoasia.com/",
		nil,
		nil,
		128*1024,
	)
	if err != nil {
		return fmtErr(err)
	}
	lower := strings.ToLower(string(body))
	lowerURL := strings.ToLower(finalURL)
	if code >= 400 ||
		strings.Contains(lowerURL, "unavailable") ||
		strings.Contains(lower, "not available in your region") ||
		strings.Contains(lower, "not available in your country") {
		return fmtLocked()
	}
	if code == http.StatusOK {
		reg := env.LandingCountry
		if reg != "HK" && reg != "MO" && reg != "TW" && reg != "SG" && reg != "PH" && reg != "TH" && reg != "ID" && reg != "MY" {
			reg = "HK"
		}
		return fmtUnlocked(reg)
	}
	return fmtErr(fmt.Errorf("响应缺少明确地区限制证据"))
}

// AbemaTV 日本
func detectAbema(ctx context.Context, env *SharedEnv) Result {
	cli := env.NewClient(10*time.Second, 5)
	code, body, _, err := regionalRequest(
		ctx,
		cli,
		http.MethodGet,
		"https://api.abema.io/v1/ip/check?device=android",
		nil,
		nil,
		16*1024,
	)
	if err != nil {
		return fmtErr(err)
	}
	if code == http.StatusOK {
		var res struct {
			IsoCountryCode string `json:"isoCountryCode"`
		}
		if json.Unmarshal(body, &res) == nil && strings.EqualFold(res.IsoCountryCode, "JP") {
			return fmtUnlocked("JP")
		}
	}
	return fmtErr(fmt.Errorf("响应缺少明确地区限制证据"))
}

// DMM TV 日本
func detectDMM(ctx context.Context, env *SharedEnv) Result {
	cli := env.NewClient(10*time.Second, 5)
	code, body, _, err := regionalRequest(
		ctx,
		cli,
		http.MethodGet,
		"https://api-public.dmm.com/v1/region",
		nil,
		nil,
		16*1024,
	)
	// 主 API 失败（如 TLS handshake failure）不终止，继续走备用站点探测
	if err == nil && code == http.StatusOK && strings.Contains(strings.ToUpper(string(body)), `"JP"`) {
		return fmtUnlocked("JP")
	}
	// 备用站点探测
	code2, body2, finalURL, err2 := regionalRequest(ctx, cli, http.MethodGet, "https://tv.dmm.com/vod/", nil, nil, 64*1024)
	if err2 == nil && code2 == http.StatusOK &&
		!strings.Contains(strings.ToLower(finalURL), "foreign") &&
		!strings.Contains(strings.ToLower(finalURL), "age_check") &&
		!strings.Contains(strings.ToLower(string(body2)), "not available in your region") {
		return fmtUnlocked("JP")
	}
	if err != nil && err2 != nil {
		return fmtErr(err)
	}
	return fmtErr(fmt.Errorf("响应缺少明确地区限制证据"))
}

// U-NEXT 日本
func detectUNext(ctx context.Context, env *SharedEnv) Result {
	cli := env.NewClient(12*time.Second, 5)
	// 用站点可达性判定：日区外会跳转至海外提示页，日区内正常返回 200
	code, body, finalURL, err := regionalRequest(ctx, cli, http.MethodGet, "https://video.unext.jp/", nil, nil, 128*1024)
	if err != nil {
		return fmtErr(err)
	}
	lower := strings.ToLower(string(body))
	lowerURL := strings.ToLower(finalURL)
	if code >= 400 ||
		strings.Contains(lowerURL, "oversea") ||
		strings.Contains(lowerURL, "unavailable") ||
		strings.Contains(lowerURL, "/region") ||
		strings.Contains(lower, "not available in your region") ||
		strings.Contains(lower, "海外からはご利用いただけません") {
		return fmtLocked()
	}
	if code == http.StatusOK {
		return fmtUnlocked("JP")
	}
	return fmtErr(fmt.Errorf("响应缺少明确地区限制证据"))
}

// TVer 日本
func detectTVer(ctx context.Context, env *SharedEnv) Result {
	cli := env.NewClient(10*time.Second, 5)
	code, body, _, err := regionalRequest(
		ctx,
		cli,
		http.MethodPost,
		"https://platform-api.tver.jp/v2/api/platform_users/browser/create",
		map[string]string{"Content-Type": "application/x-www-form-urlencoded"},
		strings.NewReader("device_type=pc"),
		16*1024,
	)
	if err != nil {
		return fmtErr(err)
	}
	if code != http.StatusOK {
		return fmtErr(fmt.Errorf("响应缺少明确地区限制证据"))
	}
	var createRes struct {
		Result struct {
			PlatformUID   string `json:"platform_uid"`
			PlatformToken string `json:"platform_token"`
		} `json:"result"`
	}
	if json.Unmarshal(body, &createRes) != nil || createRes.Result.PlatformUID == "" {
		return fmtErr(fmt.Errorf("响应缺少明确地区限制证据"))
	}

	homeURL := fmt.Sprintf(
		"https://platform-api.tver.jp/service/api/v1/callHome?platform_uid=%s&platform_token=%s&require_data=mylist",
		createRes.Result.PlatformUID, createRes.Result.PlatformToken,
	)
	code2, body2, _, err2 := regionalRequest(
		ctx,
		cli,
		http.MethodGet,
		homeURL,
		map[string]string{"x-tver-platform-type": "web"},
		nil,
		64*1024,
	)
	if err2 != nil {
		return fmtErr(err2)
	}
	// 已成功换取 platform_token 说明日区放行；callHome 返回体结构随版本变化，不能只认 components
	if code2 == http.StatusOK && !strings.Contains(string(body2), `"error"`) {
		return fmtUnlocked("JP")
	}
	return fmtErr(fmt.Errorf("响应缺少明确地区限制证据"))
}

// Telasa 日本
func detectTelasa(ctx context.Context, env *SharedEnv) Result {
	cli := env.NewClient(10*time.Second, 5)
	code, body, _, err := regionalRequest(
		ctx,
		cli,
		http.MethodGet,
		"https://api-videopass-anon.kddi-video.com/v1/playback/system_status",
		map[string]string{
			"X-Device-ID": "d36f8e6b-e344-4f5e-9a55-90aeb3403799",
		},
		nil,
		16*1024,
	)
	if err != nil {
		return fmtErr(err)
	}
	if code == http.StatusOK && !strings.Contains(strings.ToUpper(string(body)), "OUTSIDE_JAPAN") {
		return fmtUnlocked("JP")
	}
	return fmtErr(fmt.Errorf("响应缺少明确地区限制证据"))
}

// Radiko 日本电台区域
func detectRadiko(ctx context.Context, env *SharedEnv) Result {
	cli := env.NewClient(10*time.Second, 5)
	code, body, _, err := regionalRequest(ctx, cli, http.MethodGet, "https://radiko.jp/area", nil, nil, 8*1024)
	if err != nil {
		return fmtErr(err)
	}
	s := string(body)
	if code == http.StatusOK && !strings.Contains(s, "OUT") {
		if m := reRadikoArea.FindStringSubmatch(s); len(m) > 1 && m[1] != "OUT" {
			return fmtUnlocked("JP")
		}
	}
	return fmtErr(fmt.Errorf("响应缺少明确地区限制证据"))
}

// HBO Max / Max 全球流媒体
func detectHBOMax(ctx context.Context, env *SharedEnv) Result {
	cli := env.NewClient(10*time.Second, 5)
	code, body, finalURL, err := regionalRequest(ctx, cli, http.MethodGet, "https://www.max.com/", nil, nil, 256*1024)
	if err != nil {
		return fmtErr(err)
	}
	lowerURL := strings.ToLower(finalURL)
	lowerBody := strings.ToLower(string(body))
	if code >= 400 ||
		strings.Contains(lowerURL, "geo-availability") ||
		strings.Contains(lowerURL, "unavailable") ||
		strings.Contains(lowerBody, "max is not available in your region") {
		return fmtLocked()
	}
	if m := reHBOMaxLocale.FindStringSubmatch(lowerURL); len(m) > 1 {
		return fmtUnlocked(m[1])
	}
	reg := env.LandingCountry
	if reg == "" {
		reg = "US"
	}
	return fmtUnlocked(reg)
}

// Hulu 美区
func detectHulu(ctx context.Context, env *SharedEnv) Result {
	cli := env.NewClient(10*time.Second, 5)
	code, body, finalURL, err := regionalRequest(
		ctx,
		cli,
		http.MethodGet,
		"https://www.hulu.com/",
		nil,
		nil,
		256*1024,
	)
	if err != nil {
		return fmtErr(err)
	}
	lowerBody := strings.ToLower(string(body))
	lowerURL := strings.ToLower(finalURL)
	// 被重定向到 disneyplus.com 时页面正文含 "Hulu" 营销文案，不能作为解锁依据
	if code == http.StatusOK &&
		!strings.Contains(lowerURL, "unavailable") &&
		!strings.Contains(lowerURL, "disneyplus") &&
		!strings.Contains(lowerBody, "not available in your region") &&
		strings.Contains(lowerBody, "hulu") {
		return fmtUnlocked("US")
	}
	return fmtErr(fmt.Errorf("响应缺少明确地区限制证据"))
}

// Amazon Prime Video
func detectPrimeVideo(ctx context.Context, env *SharedEnv) Result {
	cli := env.NewClient(10*time.Second, 5)
	code, body, _, err := regionalRequest(ctx, cli, http.MethodGet, "https://www.primevideo.com/", nil, nil, 512*1024)
	if err != nil {
		return fmtErr(err)
	}
	if code != http.StatusOK {
		return fmtErr(fmt.Errorf("响应缺少明确地区限制证据"))
	}
	if m := rePrimeTerritory.FindSubmatch(body); len(m) > 1 {
		c := string(m[1])
		if c != "CN" {
			return fmtUnlocked(c)
		}
	}
	return fmtErr(fmt.Errorf("响应缺少明确地区限制证据"))
}

// Paramount+
func detectParamount(ctx context.Context, env *SharedEnv) Result {
	cli := env.NewClient(10*time.Second, 5)
	code, _, finalURL, err := regionalRequest(ctx, cli, http.MethodGet, "https://www.paramountplus.com/", nil, nil, 128*1024)
	if err != nil {
		return fmtErr(err)
	}
	lowerURL := strings.ToLower(finalURL)
	if code >= 400 || strings.Contains(lowerURL, "/intl/") || strings.Contains(lowerURL, "unavailable") {
		return fmtErr(fmt.Errorf("响应缺少明确地区限制证据"))
	}
	reg := env.LandingCountry
	if reg == "" {
		reg = "US"
	}
	return fmtUnlocked(reg)
}

// Discovery+
func detectDiscovery(ctx context.Context, env *SharedEnv) Result {
	cli := env.NewClient(10*time.Second, 5)
	code, body, finalURL, err := regionalRequest(
		ctx,
		cli,
		http.MethodGet,
		"https://www.discoveryplus.com/",
		nil,
		nil,
		128*1024,
	)
	if err != nil {
		return fmtErr(err)
	}
	lower := strings.ToLower(string(body))
	lowerURL := strings.ToLower(finalURL)
	if code >= 400 ||
		strings.Contains(lowerURL, "unavailable") ||
		strings.Contains(lower, "not available in your region") ||
		strings.Contains(lower, "not available in your country") {
		return fmtLocked()
	}
	if code == http.StatusOK {
		return fmtUnlocked("US")
	}
	return fmtErr(fmt.Errorf("响应缺少明确地区限制证据"))
}

// Peacock TV (NBCUniversal 美区)
func detectPeacock(ctx context.Context, env *SharedEnv) Result {
	cli := env.NewClient(10*time.Second, 5)
	code, _, finalURL, err := regionalRequest(ctx, cli, http.MethodGet, "https://www.peacocktv.com/", nil, nil, 128*1024)
	if err != nil {
		return fmtErr(err)
	}
	lower := strings.ToLower(finalURL)
	if code >= 400 || strings.Contains(lower, "unavailable") {
		return fmtErr(fmt.Errorf("响应缺少明确地区限制证据"))
	}
	return fmtUnlocked("US")
}

// DAZN 体育流媒体
func detectDAZN(ctx context.Context, env *SharedEnv) Result {
	cli := env.NewClient(10*time.Second, 5)
	payload := `{"LandingPageKey":"generic","Languages":"en-US,en","Platform":"web","Manufacturer":"","PromoCode":"","Version":"2"}`
	code, body, _, err := regionalRequest(
		ctx,
		cli,
		http.MethodPost,
		"https://startup.core.indazn.com/misl/v5/Startup",
		map[string]string{"Content-Type": "application/json"},
		strings.NewReader(payload),
		32*1024,
	)
	if err != nil {
		return fmtErr(err)
	}
	if code == http.StatusOK {
		var res struct {
			Region struct {
				IsAllowed         *bool  `json:"isAllowed"`
				GeolocatedCountry string `json:"GeolocatedCountry"`
			} `json:"Region"`
		}
		if json.Unmarshal(body, &res) == nil && res.Region.IsAllowed != nil {
			if !*res.Region.IsAllowed {
				return fmtLocked()
			}
			return fmtUnlocked(strings.ToUpper(res.Region.GeolocatedCountry))
		}
	}
	return fmtErr(fmt.Errorf("响应缺少明确地区限制证据"))
}

// ESPN+ 美区
func detectESPN(ctx context.Context, env *SharedEnv) Result {
	cli := env.NewClient(10*time.Second, 5)
	code, body, _, err := regionalRequest(
		ctx,
		cli,
		http.MethodGet,
		"https://watch.product.api.espn.com/api/product/v3/watchespn/web/home?tz=America/New_York&lang=en",
		nil,
		nil,
		64*1024,
	)
	if err != nil {
		return fmtErr(err)
	}
	if code == http.StatusOK && strings.Contains(string(body), `"page"`) {
		return fmtUnlocked("US")
	}
	return fmtErr(fmt.Errorf("响应缺少明确地区限制证据"))
}

// Disney+ Hotstar (东南亚/印度)
func detectHotstar(ctx context.Context, env *SharedEnv) Result {
	cli := env.NewClient(10*time.Second, 5)
	code, _, finalURL, err := regionalRequest(ctx, cli, http.MethodGet, "https://www.hotstar.com/", nil, nil, 64*1024)
	if err != nil {
		return fmtErr(err)
	}
	lower := strings.ToLower(finalURL)
	if code >= 400 || strings.Contains(lower, "unavailable") || strings.Contains(lower, "error") {
		return fmtErr(fmt.Errorf("响应缺少明确地区限制证据"))
	}
	for _, seg := range strings.Split(lower, "/") {
		if len(seg) == 2 && seg != "en" {
			return fmtUnlocked(seg)
		}
	}
	if env.LandingCountry != "" {
		return fmtUnlocked(env.LandingCountry)
	}
	return fmtErr(fmt.Errorf("响应缺少明确地区限制证据"))
}
