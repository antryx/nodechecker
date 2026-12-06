package unlock

import (
	"context"
	"crypto/md5"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/goccy/go-json"
)

func init() {
	// ================= 大陆 / 港 / 澳 / 台 区域流媒体 =================
	Register(PlatformDef{ID: "bilibili_hkmctw", ColumnName: "B站港澳台", Category: "CN/HK/TW", Detect: detectBilibiliHKMCTW})
	Register(PlatformDef{ID: "bilibili_tw", ColumnName: "B站台湾", Category: "CN/HK/TW", Detect: detectBilibiliTW})
	Register(PlatformDef{ID: "bahamut", ColumnName: "巴哈姆特", Category: "CN/HK/TW", Detect: detectBahamut})

}

type regionalResponseError struct {
	reason  string
	message string
}

func (e *regionalResponseError) Error() string { return e.message }

func regionalError(err error) Result {
	var response *regionalResponseError
	if errors.As(err, &response) {
		return Result{Status: StatusError, Reason: response.reason, Err: err}
	}
	return fmtErr(err)
}

// regionalRequest 把泛化的 HTTP 错误或挑战页视为「证据不足」；
// 是否构成地区限制由各检测器随后的地区专属证据判断。
func regionalRequest(ctx context.Context, client *http.Client, method, targetURL string, headers map[string]string, body io.Reader, maxBytes int64) (int, []byte, string, error) {
	code, data, finalURL, err := doRequestRead(ctx, client, method, targetURL, headers, body, maxBytes)
	if err != nil {
		return code, data, finalURL, err
	}
	lower := strings.ToLower(string(data))
	if strings.Contains(lower, "cf_chl_") || strings.Contains(lower, "just a moment") {
		return code, nil, finalURL, &regionalResponseError{"challenge", fmt.Sprintf("地区媒体接口 HTTP %d 验证页，无法确认可用性", code)}
	}
	if code >= 400 {
		reason := "http_error"
		if code == http.StatusForbidden {
			reason = "forbidden_ambiguous"
		}
		if code == http.StatusTooManyRequests {
			reason = "rate_limited"
		}
		return code, nil, finalURL, &regionalResponseError{reason, fmt.Sprintf("地区媒体接口 HTTP %d，无法确认可用性", code)}
	}
	return code, data, finalURL, nil
}

func randomBiliSession() string {
	raw := fmt.Sprintf("%d-%d", time.Now().UnixNano(), rand.Uint64())
	sum := md5.Sum([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func probeBilibiliBangumi(ctx context.Context, env *SharedEnv, epID, cid, defaultRegion string) Result {
	cli := env.NewClient(5)
	apiURL := fmt.Sprintf(
		"https://api.bilibili.com/pgc/player/web/playurl?avid=0&cid=%s&qn=0&type=&otype=json&ep_id=%s&fourk=1&fnver=0&fnval=16&session=%s",
		cid, epID, randomBiliSession(),
	)
	code, body, _, err := regionalRequest(ctx, cli, http.MethodGet, apiURL, nil, nil, 32*1024)
	if err != nil {
		return regionalError(err)
	}
	if code != http.StatusOK {
		return fmtErr(fmt.Errorf("Bilibili HTTP %d，无法判断地区限制", code))
	}
	var res struct {
		Code *int `json:"code"`
	}
	if err := json.Unmarshal(body, &res); err != nil || res.Code == nil {
		return Result{Status: StatusError, Reason: "invalid_response", Err: fmt.Errorf("Bilibili 响应缺少有效状态码")}
	}
	switch *res.Code {
	case 0:
		return Result{Status: StatusUnlocked, Region: defaultRegion, Evidence: "B站限定番剧播放接口 code=0"}
	case -10403:
		// 番剧播放接口的地区限制码；HTTP 风控和其他业务错误不可按锁区处理。
		return Result{Status: StatusLocked, Evidence: "B站限定番剧播放接口 code=-10403"}
	default:
		return Result{Status: StatusError, Reason: "business_error", Err: fmt.Errorf("Bilibili 接口状态码 %d，无法判断地区限制", *res.Code)}
	}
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
var reBahamutSN = regexp.MustCompile(`animeVideo\.php\?sn=(\d{3,})`)

func detectBahamut(ctx context.Context, env *SharedEnv) Result {
	cli := env.NewBrowserClient(5)
	jar, err := cookiejar.New(nil)
	if err != nil {
		return fmtErr(err)
	}
	cli.Jar = jar
	secHeaders := map[string]string{
		"User-Agent":         defaultDesktopUA,
		"Accept-Language":    "zh-TW,zh;q=0.9,en-US;q=0.8,en;q=0.7",
		"Sec-Ch-Ua":          `"Chromium";v="131", "Not_A Brand";v="24"`,
		"Sec-Ch-Ua-Mobile":   "?0",
		"Sec-Ch-Ua-Platform": `"Windows"`,
	}

	// 先访问首页：既预热 WAF/会话 Cookie（裸调 ajax 接口易被判异常流量直接 403），
	// 又从首页动态提取当前在播剧集 sn，避免写死的 sn=37783 下架或转为 VIP 后全部退化为「-」。
	// 首页失败不阻断后续 AJAX 探测（仍回退到默认 sn）。
	sn := "37783"
	homeHeaders := map[string]string{
		"User-Agent":                defaultDesktopUA,
		"Accept":                    "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
		"Accept-Language":           secHeaders["Accept-Language"],
		"Sec-Ch-Ua":                 secHeaders["Sec-Ch-Ua"],
		"Sec-Ch-Ua-Mobile":          secHeaders["Sec-Ch-Ua-Mobile"],
		"Sec-Ch-Ua-Platform":        secHeaders["Sec-Ch-Ua-Platform"],
		"Sec-Fetch-Dest":            "document",
		"Sec-Fetch-Mode":            "navigate",
		"Sec-Fetch-Site":            "none",
		"Upgrade-Insecure-Requests": "1",
	}
	if code, homeBody, _, homeErr := doRequestRead(ctx, cli, http.MethodGet, "https://ani.gamer.com.tw/", homeHeaders, nil, 512*1024); homeErr == nil && code == http.StatusOK {
		if m := reBahamutSN.FindSubmatch(homeBody); len(m) > 1 {
			sn = string(m[1])
		}
	}

	// 先导航到具体剧集播放页：WAF 会校验 AJAX 接口必须来自 animeVideo.php 会话路径，
	// 直接用首页作为 Referer 裸调 getdeviceid.php / token.php 会被判异常流量返回 403。
	videoURL := "https://ani.gamer.com.tw/animeVideo.php?sn=" + url.QueryEscape(sn)
	videoHeaders := map[string]string{
		"User-Agent":                defaultDesktopUA,
		"Accept":                    homeHeaders["Accept"],
		"Accept-Language":           secHeaders["Accept-Language"],
		"Referer":                   "https://ani.gamer.com.tw/",
		"Sec-Ch-Ua":                 secHeaders["Sec-Ch-Ua"],
		"Sec-Ch-Ua-Mobile":          secHeaders["Sec-Ch-Ua-Mobile"],
		"Sec-Ch-Ua-Platform":        secHeaders["Sec-Ch-Ua-Platform"],
		"Sec-Fetch-Dest":            "document",
		"Sec-Fetch-Mode":            "navigate",
		"Sec-Fetch-Site":            "same-origin",
		"Sec-Fetch-User":            "?1",
		"Upgrade-Insecure-Requests": "1",
	}
	xhrReferer := "https://ani.gamer.com.tw/"
	if code, _, _, videoErr := doRequestRead(ctx, cli, http.MethodGet, videoURL, videoHeaders, nil, 512*1024); videoErr == nil && code == http.StatusOK {
		xhrReferer = videoURL
	}

	// 浏览器同源 XHR GET 不携带 Origin 头；多带 Origin 反而容易命中 WAF 异常请求规则。
	headers := map[string]string{
		"Accept":             "application/json, text/javascript, */*; q=0.01",
		"Accept-Language":    secHeaders["Accept-Language"],
		"User-Agent":         secHeaders["User-Agent"],
		"Referer":            xhrReferer,
		"X-Requested-With":   "XMLHttpRequest",
		"Sec-Ch-Ua":          secHeaders["Sec-Ch-Ua"],
		"Sec-Ch-Ua-Mobile":   secHeaders["Sec-Ch-Ua-Mobile"],
		"Sec-Ch-Ua-Platform": secHeaders["Sec-Ch-Ua-Platform"],
		"Sec-Fetch-Dest":     "empty",
		"Sec-Fetch-Mode":     "cors",
		"Sec-Fetch-Site":     "same-origin",
	}
	_, devBody, _, err := regionalRequest(ctx, cli, http.MethodGet, "https://ani.gamer.com.tw/ajax/getdeviceid.php", headers, nil, 16*1024)
	if err != nil {
		res := regionalError(err)
		if res.Err != nil {
			res.Err = fmt.Errorf("巴哈姆特 getdeviceid (referer=%s): %w", xhrReferer, res.Err)
		}
		return res
	}
	var dev struct {
		DeviceID string `json:"deviceid"`
	}
	if json.Unmarshal(devBody, &dev) != nil || dev.DeviceID == "" {
		return Result{Status: StatusError, Reason: "insufficient_evidence", Err: fmt.Errorf("巴哈姆特 getdeviceid 响应缺少设备 ID")}
	}

	tokURL := fmt.Sprintf("https://ani.gamer.com.tw/ajax/token.php?adID=89422&sn=%s&device=%s", url.QueryEscape(sn), url.QueryEscape(dev.DeviceID))
	_, tokBody, _, err2 := regionalRequest(ctx, cli, http.MethodGet, tokURL, headers, nil, 16*1024)
	if err2 != nil {
		res := regionalError(err2)
		if res.Err != nil {
			res.Err = fmt.Errorf("巴哈姆特 token (sn=%s): %w", sn, res.Err)
		}
		return res
	}
	var token struct {
		AnimeSN int    `json:"animeSn"`
		Error   string `json:"error"`
		Message string `json:"message"`
	}
	if json.Unmarshal(tokBody, &token) != nil {
		return Result{Status: StatusError, Reason: "invalid_response", Err: fmt.Errorf("巴哈姆特 token 响应格式无效")}
	}
	if token.AnimeSN > 0 {
		// 内容可请求不代表 IP 地理位置一定在台湾。
		return Result{Status: StatusUnlocked, Evidence: "巴哈姆特 token 返回正数 animeSn，未验证实际播放"}
	}
	combined := token.Error + " " + token.Message
	const denied = "很抱歉！本節目因授權因素無法在您的所在地區播放。"
	regionDenied := strings.Contains(combined, denied) ||
		(strings.Contains(combined, "授權") && (strings.Contains(combined, "所在地區") || strings.Contains(combined, "地區") || strings.Contains(combined, "區域"))) ||
		strings.Contains(combined, "僅限台灣") || strings.Contains(combined, "只限台灣") || strings.Contains(combined, "限台灣地區")
	if regionDenied {
		return Result{Status: StatusLocked, Evidence: "巴哈姆特 token 返回明确地区授权拒绝文案"}
	}
	return Result{Status: StatusError, Reason: "insufficient_evidence", Err: fmt.Errorf("响应缺少明确地区限制证据")}
}
