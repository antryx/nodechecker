package unlock

import (
	"context"
	"crypto/md5"
	"encoding/hex"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"strings"
	"time"

	"github.com/goccy/go-json"
)

func init() {
	// ================= 大陆 / 港 / 澳 / 台 区域流媒体 =================
	Register(PlatformDef{ID: "bilibili_cn", ColumnName: "B站大陆", Category: "CN/HK/TW", Detect: detectBilibiliCN})
	Register(PlatformDef{ID: "bilibili_hkmctw", ColumnName: "B站港澳台", Category: "CN/HK/TW", Detect: detectBilibiliHKMCTW})
	Register(PlatformDef{ID: "bilibili_tw", ColumnName: "B站台湾", Category: "CN/HK/TW", Detect: detectBilibiliTW})
	Register(PlatformDef{ID: "bahamut", ColumnName: "巴哈姆特", Category: "CN/HK/TW", Detect: detectBahamut})

}

// regionalRequest 把泛化的 HTTP 错误或挑战页视为「证据不足」；
// 是否构成地区限制由各检测器随后的地区专属证据判断。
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
	if err := json.Unmarshal(body, &res); err != nil || res.Code == nil {
		return fmtErr(fmt.Errorf("Bilibili 响应缺少有效状态码"))
	}
	switch *res.Code {
	case 0:
		return fmtUnlocked(defaultRegion)
	case -10403:
		// 番剧播放接口的地区限制码；HTTP 风控和其他业务错误不可按锁区处理。
		return fmtLocked()
	default:
		return fmtErr(fmt.Errorf("Bilibili 接口状态码 %d，无法判断地区限制", *res.Code))
	}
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
	jar, err := cookiejar.New(nil)
	if err != nil {
		return fmtErr(err)
	}
	cli.Jar = jar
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

	tokURL := fmt.Sprintf("https://ani.gamer.com.tw/ajax/token.php?adID=89422&sn=37783&device=%s", url.QueryEscape(dev.DeviceID))
	_, tokBody, _, err2 := regionalRequest(ctx, cli, http.MethodGet, tokURL, nil, nil, 16*1024)
	if err2 != nil {
		return fmtErr(err2)
	}
	var token struct {
		AnimeSN int    `json:"animeSn"`
		Error   string `json:"error"`
		Message string `json:"message"`
	}
	if json.Unmarshal(tokBody, &token) != nil {
		return fmtErr(fmt.Errorf("巴哈姆特 token 响应格式无效"))
	}
	if token.AnimeSN > 0 {
		// 内容可请求不代表 IP 地理位置一定在台湾。
		return fmtUnlocked("")
	}
	const denied = "很抱歉！本節目因授權因素無法在您的所在地區播放。"
	if strings.Contains(token.Error, denied) || strings.Contains(token.Message, denied) {
		return fmtLocked()
	}
	return fmtErr(fmt.Errorf("响应缺少明确地区限制证据"))
}
