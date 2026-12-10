package unlock

import (
	"context"
	"errors"
	"fmt"
	"io"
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

// regionalRequest 把泛化的 HTTP 错误或挑战页视为「证据不足」，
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

// B站港澳台 / B站台湾实现见 media_bilibili.go（多季动态分集 + SSR/AreaLimitPanel + 匿名整集/试看区分）。

// 巴哈姆特动画疯 (ani.gamer.com.tw)
var reBahamutSN = regexp.MustCompile(`animeVideo\.php\?sn=(\d{3,})`)

// bahamutSNDefaults 首页不可访问或未提取到 sn 时的备选池。这些是公开动画集数 ID，
// 非节点入口、订阅或凭证信息。
var bahamutSNDefaults = []string{"37783", "41234", "39301", "37782", "37784"}

// bahamutMaxSNCandidates 首页提取到的 sn 最多保留几个作为候选。
const bahamutMaxSNCandidates = 5

// bahamutAdIDs token.php 的 adID 候选，避免单一固定值导致全部拒绝。
var bahamutAdIDs = []string{"89422", "89423", "89421"}

// bahamutDeniedPatterns 地区拒绝文案模式，覆盖繁体/简体/英文变体，避免把
// 非繁体拒绝误判为「证据不足」。× 判定仍须命中明确地区拒绝文案。
var bahamutDeniedPatterns = []string{
	"很抱歉！本節目因授權因素無法在您的所在地區播放。",
	"本節目僅限台灣地區播放",
	"僅限台灣",
	"只限台灣",
	"限台灣地區",
	"本动画仅限台湾地区播放",
	"only available in Taiwan",
	"Taiwan only",
}

// bahamutRegionDenied 判断 token 返回文案是否包含明确的地区拒绝证据。
func bahamutRegionDenied(combined string) bool {
	lower := strings.ToLower(combined)
	for _, pat := range bahamutDeniedPatterns {
		if strings.Contains(lower, strings.ToLower(pat)) {
			return true
		}
	}
	// 保留原有的关键词组合兜底：出现「授權」且伴随地区相关词。
	if strings.Contains(lower, "授權") &&
		(strings.Contains(lower, "所在地區") || strings.Contains(lower, "地區") || strings.Contains(lower, "區域")) {
		return true
	}
	return false
}

// isRetryableBahamutError 判断错误是否值得短暂重试：仅限瞬时网络故障或 5xx 服务端抖动；
// WAF 403 / 429 / Cloudflare 验证页重试只会空耗 10s 单平台预算并触发外层整轮超时重试。
func isRetryableBahamutError(err error) bool {
	if err == nil {
		return false
	}
	var respErr *regionalResponseError
	if errors.As(err, &respErr) {
		switch respErr.reason {
		case "forbidden_ambiguous", "rate_limited", "challenge":
			return false
		case "http_error":
			return true
		}
	}
	msg := strings.ToLower(err.Error())
	for _, tok := range []string{"connection reset", "eof", "broken pipe", "502", "503", "504"} {
		if strings.Contains(msg, tok) {
			return true
		}
	}
	return false
}

func hasRemainingBudget(ctx context.Context, need time.Duration) bool {
	if ctx.Err() != nil {
		return false
	}
	deadline, ok := ctx.Deadline()
	return !ok || time.Until(deadline) > need
}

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

	// === 第 1 阶段：首页预热 + 提取 sn 候选池 ===
	// 首页既预热 WAF/会话 Cookie，又从页面动态提取当前在播剧集 sn。首页失败不阻断后续探测，
	// 回退到备选 sn 池，避免单一硬编码 sn 下架或转 VIP 后全部退化为「-」。
	snCandidates := bahamutSNDefaults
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
		if matches := reBahamutSN.FindAllSubmatch(homeBody, -1); len(matches) > 0 {
			seen := map[string]bool{}
			var extracted []string
			for _, m := range matches {
				s := string(m[1])
				if !seen[s] {
					seen[s] = true
					extracted = append(extracted, s)
					if len(extracted) >= bahamutMaxSNCandidates {
						break
					}
				}
			}
			if len(extracted) > 0 {
				snCandidates = extracted
			}
		}
	}

	// === 第 2 阶段：对每个 sn 候选，尝试完整探测链 ===
	// 任一 sn 返回明确结论（√/×）或明确风控/限流拦截即直接返回，避免无意义耗尽整轮预算。
	var lastRes Result
	forbiddenCount := 0
	for _, sn := range snCandidates {
		select {
		case <-ctx.Done():
			return Result{Status: StatusError, Reason: "request_error", Err: ctx.Err()}
		default:
		}

		res := tryBahamutSN(ctx, cli, sn, secHeaders)
		switch res.Status {
		case StatusUnlocked, StatusLocked:
			return res
		case StatusError:
			lastRes = res
			if res.Reason == "challenge" || res.Reason == "rate_limited" {
				return res
			}
			if res.Reason == "forbidden_ambiguous" {
				forbiddenCount++
				if forbiddenCount >= 2 {
					return res
				}
			}
			if !hasRemainingBudget(ctx, 1200*time.Millisecond) {
				return res
			}
		}
	}

	if lastRes.Err != nil {
		reason := lastRes.Reason
		if reason == "" {
			reason = "insufficient_evidence"
		}
		return Result{Status: StatusError, Reason: reason,
			Err: fmt.Errorf("巴哈姆特全部 sn 候选均未获得明确结论，最后错误: %w", lastRes.Err)}
	}
	return Result{Status: StatusError, Reason: "insufficient_evidence", Err: errors.New("巴哈姆特无可用 sn 候选")}
}

// tryBahamutSN 对单个 sn 执行完整的「播放页 → getdeviceid → token」探测链。
// 返回 StatusUnlocked / StatusLocked 时表示已获得明确结论；返回 StatusError 表示
// 该 sn 候选因 WAF/网络/解析问题未能得出结论，应由 detectBahamut 继续尝试下一个 sn。
func tryBahamutSN(ctx context.Context, cli *http.Client, sn string, secHeaders map[string]string) Result {
	// 播放页：WAF 会校验 AJAX 接口的 Referer 必须来自 animeVideo.php 会话路径。
	// 即使播放页本身不可访问，仍构造该 sn 的播放页 URL 作为 Referer 发送 AJAX。
	videoURL := "https://ani.gamer.com.tw/animeVideo.php?sn=" + url.QueryEscape(sn)
	videoHeaders := map[string]string{
		"User-Agent":                defaultDesktopUA,
		"Accept":                    "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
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

	// --- getdeviceid：仅对瞬时网络/5xx 故障做 1 次短退避重试，避免吃光尝试预算 ---
	var devBody []byte
	var devErr error
	for attempt := 0; attempt < 2; attempt++ {
		select {
		case <-ctx.Done():
			return Result{Status: StatusError, Reason: "request_error", Err: ctx.Err()}
		default:
		}
		if attempt > 0 {
			if !hasRemainingBudget(ctx, 1200*time.Millisecond) {
				break
			}
			select {
			case <-ctx.Done():
				return Result{Status: StatusError, Reason: "request_error", Err: ctx.Err()}
			case <-time.After(300 * time.Millisecond):
			}
		}
		_, body, _, err := regionalRequest(ctx, cli, http.MethodGet, "https://ani.gamer.com.tw/ajax/getdeviceid.php", headers, nil, 16*1024)
		if err == nil {
			devBody = body
			devErr = nil
			break
		}
		devErr = err
		if !isRetryableBahamutError(err) {
			break
		}
	}
	if devErr != nil {
		res := regionalError(devErr)
		if res.Err != nil {
			res.Err = fmt.Errorf("巴哈姆特 getdeviceid (sn=%s, referer=%s): %w", sn, xhrReferer, res.Err)
		}
		return res
	}

	var dev struct {
		DeviceID string `json:"deviceid"`
	}
	if json.Unmarshal(devBody, &dev) != nil || dev.DeviceID == "" {
		return Result{Status: StatusError, Reason: "insufficient_evidence",
			Err: fmt.Errorf("巴哈姆特 getdeviceid (sn=%s) 响应缺少设备 ID", sn)}
	}

	// --- token：adID 轮换；遇到 WAF 403 / 429 / 验证页立即停止，不重复无谓请求 ---
	var tokBody []byte
	var tokErr error
	for _, adID := range bahamutAdIDs {
		tokURL := fmt.Sprintf("https://ani.gamer.com.tw/ajax/token.php?adID=%s&sn=%s&device=%s",
			adID, url.QueryEscape(sn), url.QueryEscape(dev.DeviceID))
		stopAdLoop := false
		for attempt := 0; attempt < 2; attempt++ {
			select {
			case <-ctx.Done():
				return Result{Status: StatusError, Reason: "request_error", Err: ctx.Err()}
			default:
			}
			if attempt > 0 {
				if !hasRemainingBudget(ctx, time.Second) {
					break
				}
				select {
				case <-ctx.Done():
					return Result{Status: StatusError, Reason: "request_error", Err: ctx.Err()}
				case <-time.After(250 * time.Millisecond):
				}
			}
			_, body, _, err := regionalRequest(ctx, cli, http.MethodGet, tokURL, headers, nil, 16*1024)
			if err == nil {
				tokBody = body
				tokErr = nil
				break
			}
			tokErr = err
			if !isRetryableBahamutError(err) {
				var respErr *regionalResponseError
				if errors.As(err, &respErr) && (respErr.reason == "challenge" || respErr.reason == "rate_limited" || respErr.reason == "forbidden_ambiguous") {
					stopAdLoop = true
				}
				break
			}
		}
		if tokErr == nil || stopAdLoop {
			break
		}
	}
	if tokErr != nil {
		res := regionalError(tokErr)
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
		return Result{Status: StatusError, Reason: "invalid_response",
			Err: fmt.Errorf("巴哈姆特 token (sn=%s) 响应格式无效", sn)}
	}
	if token.AnimeSN > 0 {
		// 内容可请求不代表 IP 地理位置一定在台湾。
		return Result{Status: StatusUnlocked, Evidence: "巴哈姆特 token 返回正数 animeSn，未验证实际播放"}
	}
	combined := token.Error + " " + token.Message
	if bahamutRegionDenied(combined) {
		return Result{Status: StatusLocked, Evidence: "巴哈姆特 token 返回明确地区授权拒绝文案"}
	}
	return Result{Status: StatusError, Reason: "insufficient_evidence",
		Err: fmt.Errorf("巴哈姆特 (sn=%s) 响应缺少明确地区限制证据", sn)}
}
