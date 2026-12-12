package unlock

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/md5"
	"encoding/hex"
	"errors"
	"fmt"
	"html"
	"io"
	"math"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/andybalholm/brotli"
	"github.com/goccy/go-json"
)

// B站限定番剧口径（匿名只读 GET；不带 SESSDATA / access_key / csrf，不带 try_look）：
//
// 样本范围：
//   - B站港澳台（HK/MO/TW 任一）：只使用明确含台的「僅限港澳台」季（如 ep183799 DARLING、
//     ss37804 摇曳露营 S2、ep717525 间谍教室）。常见脚本样本 ep678506 在 oneclickvirt /
//     nkeonkeo / HsukqiLee / CloudPassenger 中均为「仅限港澳」，不用于含台列判 ×。
//   - B站台湾（仅限台湾）：使用 ep268176《進擊的巨人 第三季 Part.2（僅限台灣地區）》与
//     ss33088《輝夜姬…（僅限台灣地區）》。旧样本 ep285145 被 BiliRoamingX 同时用于 HK/TW
//     测速（属港澳台样本），不再用于证明台湾独占。若元数据标题与声明范围冲突，按 scope_mismatch
//     处理，不据以判 ×；season.areas 是出品地区（如日本），绝不当作授权地区。
//
// 每种子证据：
//   1) season：GET api.bilibili.com/pgc/view/web/season（ep_id 或 season_id），取季标题、
//      rights.area_limit / payment 与正片分集（跳过预告、未发布与专区采访），动态选择免费正片并
//      使用当前 aid/bvid/cid；不写死历史 cid（ep183799 的 cid 多年间多次变更）。
//   2) page：桌面浏览器 TLS + CookieJar GET www.bilibili.com/bangumi/play/{ep|ss}<id>，同站 HTTPS
//      手工 ≤3 跳；解析 playurlSSRData / window.__playinfo__（含 plugins AreaLimitPanel、
//      play_check）、__NEXT_DATA__ dehydratedState(simple/season)、__INITIAL_STATE__ 与去脚本后的
//      可见文案。view/web/season 在锁区与下架时都可能回 -404（BBDownT#46），必须靠 AreaLimitPanel /
//      AREA_LIMIT / 明确地区拒绝文案区分。
//   3) play：无可用 SSR 或切换到同季免费分集时，先经 x/frontend/finger/spi 预热匿名 buvid3/4，
//      GET /pgc/player/web/v2/playurl（fnval=16，无 from_client=BROWSER 以免 DRM_UNSUPPORTED，
//      无 try_look）；仅 HTTP 404、明确非 DASH 表示或带 cid 的 -400 时有界回退。
//   4) zone：同节点单飞 GET /x/web-interface/zone，仅映射 country_code（852/853/886/86 等无歧义
//      区号）或精确地区名，绝不记录 addr / 经纬度 / ISP，也绝不把「中國台灣」子串误判成 CN。
//
// 判定：
//   - √：范围内样本匿名 code=0，非 AREA_LIMIT / AreaLimitPanel 阻断，非 PLAY_PREVIEW / is_preview=1 /
//     PLAY_NONE / 短试看残片，且 PLAY_WHOLE（或 play_video_type=whole）或显式 is_preview=0 并具真实视频流。
//     accept_quality / support_formats 在试看响应中同样列出会员清晰度，不作权益依据。
//   - √(会员未验证)：无锁区证据，范围内样本明确为大会员/付费试看（或权限拒绝），且获同范围 zone
//     自识别印证，或经标题范围 + AreaLimitPanel(is_block=false) / SSR VIP 试看 + area_limit>0 / 页内
//     会员试看文案印证。未经印证的试看 / -10403 权限码保持 -(entitlement_unverified)。
//   - ×：范围内样本明确 limit_play_reason=AREA_LIMIT、AreaLimitPanel.is_block=true、去脚本可见地区
//     拒绝文案，或 -10403 / 6002003 / 10015001 / 10004001 / 10003003 等携带明确地区拒绝文案。
//     裸 -10403、大会员专享 / 权限不足 / -403 / pay 弹窗不单独判 ×。
//   - -：-352 / -412 / HTTP 412 / WAF（风控）、-509 / -799 / 429（限流）、无地区证据 403、外跳 / 降级 /
//     登录跳转、传输 / 截断 / 超时、全部样本下架（catalog_unavailable）或范围漂移（scope_mismatch）。
//
// CSV 国家码：仅当同节点 zone 自识别为 HK/MO/TW 且落入本列已解锁范围时输出（bilibili_pgc+zone）；
// 片单标签 HK/MO/TW 本身不是访问国，无 zone 印证或 zone 不在范围内时保持纯 √ / √(会员未验证)。
// 边界：匿名正片可解析 ≠ 登录、大会员 / 付费单集权益或 CDN 实际起播。

const (
	maxBiliSmallBody  = 16 * 1024
	maxBiliPlayBody   = 256 * 1024
	maxBiliSeasonBody = 384 * 1024
	maxBiliPageBody   = 1024 * 1024
	maxBiliHops       = 3
	biliWarmWait      = 250 * time.Millisecond
	biliZoneFastWait  = 150 * time.Millisecond
	biliZoneGrace     = 900 * time.Millisecond
	biliNoCode        = math.MinInt
)

type biliSeedSpec struct {
	kind     string // ep / ss
	id       string
	avid     string
	declared string // hkmctw / tw
}

var (
	biliHKMCTWSeeds = []biliSeedSpec{
		{kind: "ep", id: "183799", avid: "18281381", declared: "hkmctw"}, // DARLING in the FRANXX（僅限港澳台地區）ss21680
		{kind: "ss", id: "37804", declared: "hkmctw"},                    // 搖曳露營△ 第二季（僅限港澳台地區）
		{kind: "ep", id: "717525", declared: "hkmctw"},                   // 間諜教室（僅限港澳台地區）ss44485
	}
	biliTWSeeds = []biliSeedSpec{
		{kind: "ep", id: "268176", avid: "50762638", declared: "tw"}, // 進擊的巨人 第三季 Part.2（僅限台灣地區）ss26963
		{kind: "ss", id: "33088", declared: "tw"},                    // 輝夜姬想讓人告白？（僅限台灣地區）
	}

	reBiliTitle      = regexp.MustCompile(`(?is)<title\b[^>]*>(.*?)</title\s*>`)
	reBiliScriptOpen = regexp.MustCompile(`(?is)<script\b[^>]*>`)
	reBiliScriptID   = regexp.MustCompile(`(?is)\bid\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))`)
	reBiliScriptEnd  = regexp.MustCompile(`(?is)</script\s*>`)
	reBiliStripBlock = regexp.MustCompile(`(?is)<script\b[^>]*>.*?</script\s*>|<style\b[^>]*>.*?</style\s*>|<noscript\b[^>]*>.*?</noscript\s*>|<!--.*?-->`)
	reBiliTags       = regexp.MustCompile(`(?s)<[^>]+>`)
	reBiliSSRAssign  = regexp.MustCompile(`(?is)(?:window\.)?(?:playurlSSRData|__playinfo__)\s*=\s*`)
	reBiliInitAssign = regexp.MustCompile(`(?is)window\.__INITIAL_STATE__\s*=\s*`)
	reBiliFinalEP    = regexp.MustCompile(`(?i)/bangumi/play/ep(\d{1,12})(?:/|$|[?#])`)
	reBiliBuvid      = regexp.MustCompile(`^[A-Za-z0-9_-]{8,96}$`)
	reBiliDigits     = regexp.MustCompile(`^\d{1,12}$`)
	reBiliBVID       = regexp.MustCompile(`^BV1[A-Za-z0-9]{9}$`)
	reBiliHKMCTWMark = regexp.MustCompile(`港澳[台臺]|港[、/ ]?澳[、/ ]?[台臺]|港[台臺]澳`)
	reBiliTWOnlyMark = regexp.MustCompile(`(?:僅限|仅限|限定|獨家|独家|only)[^）)\n]{0,8}[台臺][灣湾]|[台臺][灣湾](?:地區|地区)?(?:限定|專屬|专属)`)
	reBiliHKMOOnlyMk = regexp.MustCompile(`(?:僅限|仅限|限定|獨家|独家|only)[^）)\n]{0,8}港澳|港澳(?:地區|地区)?(?:限定|專屬|专属)`)
	reBiliCNOnlyMark = regexp.MustCompile(`(?:僅限|仅限|限定)[^）)\n]{0,8}(?:大陸|大陆|內地|内地)`)
	reBiliEnglishGeo = regexp.MustCompile(`(?i)the area is inaccessible|not available in your (?:region|country|area)|region[ -]restricted|geo[ -]block`)
)

func randomBiliSession() string {
	raw := fmt.Sprintf("%d-%d", time.Now().UnixNano(), rand.Uint64())
	sum := md5.Sum([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// biliTitleScope 只从显式授权范围标记归纳片单范围；港澳台优先于台湾/港澳子集。
func biliTitleScope(title string) string {
	t := strings.TrimSpace(html.UnescapeString(title))
	if t == "" {
		return "none"
	}
	if reBiliHKMCTWMark.MatchString(t) {
		return "hkmctw"
	}
	if reBiliTWOnlyMark.MatchString(t) {
		return "tw"
	}
	if reBiliHKMOOnlyMk.MatchString(t) {
		return "hkmo"
	}
	if reBiliCNOnlyMark.MatchString(t) {
		return "cn"
	}
	return "none"
}

func biliScopeFits(scope, column string) bool {
	if column == "tw" {
		return scope == "tw"
	}
	return scope == "hkmctw"
}

func biliZoneFits(cc, column string) bool {
	if column == "tw" {
		return cc == "TW"
	}
	return cc == "HK" || cc == "MO" || cc == "TW"
}

func biliCatalogLabel(column string) string {
	if column == "tw" {
		return "TW"
	}
	return "HK/MO/TW"
}

func biliRegionDeniedCopy(s string) bool {
	if s == "" {
		return false
	}
	for _, tok := range []string{
		"所在地区不可观看", "所在地區不可觀看", "所在地区不能观看", "所在地區不能觀看",
		"所在的地区无法观看", "所在的地區無法觀看", "所在的地区不能观看", "所在的地區不能觀看",
		"所在地區無法收看", "所在地区无法收看", "地区无法观看本片", "地區無法觀看本片",
		"版权地区受限", "版權地區受限", "地区限制", "地區限制", "区域限制", "區域限制",
	} {
		if strings.Contains(s, tok) {
			return true
		}
	}
	if (strings.Contains(s, "根据版权方要求") || strings.Contains(s, "根據版權方要求")) &&
		(strings.Contains(s, "无法观看") || strings.Contains(s, "無法觀看") || strings.Contains(s, "不可观看") || strings.Contains(s, "不可觀看")) {
		return true
	}
	return reBiliEnglishGeo.MatchString(s)
}

// biliEntitlementMsg 用于短业务 message / dialog.msg；此处「大会员」「未登录」本身是状态描述。
func biliEntitlementMsg(s string) bool {
	if s == "" {
		return false
	}
	lower := strings.ToLower(s)
	for _, tok := range []string{
		"大会员", "大會員", "会员专享", "會員專享", "会员免费看", "會員免費看",
		"抢先看", "搶先看", "付费", "付費", "购买", "購買", "权限不足", "權限不足",
		"专享限制", "專享限制", "试看", "試看", "preview", "premium", "vip", "purchase", "entitle",
		"未登录", "未登錄", "登录后", "登錄後", "login",
	} {
		if strings.Contains(lower, tok) {
			return true
		}
	}
	return false
}

// biliEntitlementVisibleCopy 用于整页去脚本可见文案：顶部导航常驻「大会员」「登录」「购买」，
// 只接受与观看权益/试看直接相关的措辞，避免导航栏把任意页面标成会员旁证。
func biliEntitlementVisibleCopy(s string) bool {
	if s == "" {
		return false
	}
	lower := strings.ToLower(s)
	for _, tok := range []string{
		"试看", "試看", "开通大会员", "開通大會員", "成为大会员", "成為大會員",
		"大会员专享", "大會員專享", "大会员免费看", "大會員免費看", "会员专享", "會員專享",
		"会员抢先", "會員搶先", "抢先看", "搶先看", "付费观看", "付費觀看", "付费抢先", "付費搶先",
		"购买本", "購買本", "权限不足", "權限不足", "专享限制", "專享限制",
		"登录后观看", "登錄後觀看", "登录后可看", "登錄後可看", "登录观看完整", "登錄觀看完整",
		"join premium", "become a premium", "preview only", "watch preview",
	} {
		if strings.Contains(lower, tok) {
			return true
		}
	}
	return false
}

func biliLimitReasonBucket(raw string) string {
	r := strings.ToUpper(strings.TrimSpace(raw))
	switch {
	case r == "":
		return "NONE"
	case r == "AREA_LIMIT" || strings.HasPrefix(r, "AREA_") || strings.Contains(r, "REGION") || strings.Contains(r, "COPYRIGHT_AREA"):
		return "AREA"
	case strings.HasPrefix(r, "VIP") || strings.Contains(r, "MEMBER"):
		return "VIP"
	case strings.HasPrefix(r, "PAY") || strings.Contains(r, "PURCHASE"):
		return "PAY"
	case strings.HasPrefix(r, "LOGIN"):
		return "LOGIN"
	case strings.HasPrefix(r, "DRM"):
		return "DRM"
	default:
		return "OTHER"
	}
}

func biliPlayDetailBucket(detail, videoType string) string {
	norm := func(s string) string {
		s = strings.ToUpper(strings.TrimSpace(strings.TrimPrefix(s, "PLAY_")))
		switch s {
		case "WHOLE", "PREVIEW", "NONE":
			return s
		default:
			return ""
		}
	}
	if d := norm(detail); d != "" {
		return strings.ToLower(d)
	}
	if d := norm(videoType); d != "" {
		return strings.ToLower(d)
	}
	return "-"
}

type biliSummaryError struct {
	summary string
	cause   error
}

func (e *biliSummaryError) Error() string { return e.summary }
func (e *biliSummaryError) Unwrap() error { return e.cause }

func isBiliTimeout(ctx context.Context, err error) bool {
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

func biliNetCode(ctx context.Context, err error) string {
	if errors.Is(err, context.Canceled) && errors.Is(ctx.Err(), context.Canceled) {
		return "skip"
	}
	if isBiliTimeout(ctx, err) {
		return "timeout"
	}
	return "neterr"
}

type biliHTTPResult struct {
	status    int
	body      []byte
	finalURL  *url.URL
	hops      int
	truncated bool
	bucket    string
	code      string // ok / foreign_redirect / signin_redirect / loop / challenge / rate_limited / forbidden / http_error / neterr / timeout / skip
	err       error
}

func newBiliNoRedirectClient(rt http.RoundTripper) *http.Client {
	cli := &http.Client{
		Transport: rt,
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

func biliRedirectHostClass(host string, allowedWWW bool) string {
	h := strings.ToLower(strings.TrimSuffix(host, "."))
	if h == "passport.bilibili.com" {
		return "signin_redirect"
	}
	if h == "api.bilibili.com" {
		return "ok"
	}
	if allowedWWW && (h == "www.bilibili.com" || h == "bilibili.com") {
		return "ok"
	}
	return "foreign_redirect"
}

func biliCheckFinalURL(u *url.URL, allowedWWW bool) string {
	if u == nil || !strings.EqualFold(u.Scheme, "https") || u.User != nil {
		return "foreign_redirect"
	}
	if p := u.Port(); p != "" && p != "443" {
		return "foreign_redirect"
	}
	return biliRedirectHostClass(u.Hostname(), allowedWWW)
}

func biliWAFChallenge(lower string) bool {
	return strings.Contains(lower, "cf_chl") ||
		strings.Contains(lower, "just a moment") ||
		strings.Contains(lower, "verify to continue") ||
		strings.Contains(lower, `"code":-412`) ||
		strings.Contains(lower, "request was banned") ||
		strings.Contains(lower, "risk control verify")
}

func biliAPIHeaders(referer string) map[string]string {
	h := map[string]string{
		"User-Agent":      defaultDesktopUA,
		"Accept":          "application/json, text/plain, */*",
		"Accept-Language": "zh-TW,zh-HK;q=0.9,zh-CN;q=0.8,en;q=0.6",
		"Accept-Encoding": "gzip, br",
	}
	if referer != "" {
		h["Referer"] = referer
	}
	return h
}

func biliPageHeaders(referer string) map[string]string {
	return map[string]string{
		"User-Agent":                defaultDesktopUA,
		"Accept":                    "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8",
		"Accept-Language":           "zh-TW,zh-HK;q=0.9,zh-CN;q=0.8,en;q=0.6",
		"Accept-Encoding":           "gzip, br",
		"Referer":                   referer,
		"Sec-Fetch-Dest":            "document",
		"Sec-Fetch-Mode":            "navigate",
		"Sec-Fetch-Site":            "same-origin",
		"Upgrade-Insecure-Requests": "1",
	}
}

// biliGet 手工跟随同站 HTTPS 跳转；先检查 WAF/HTTP，JSON 业务码由调用方在 HTTP 403/412 时进一步细分。
func biliGet(ctx context.Context, cli *http.Client, target string, headers map[string]string, maxBytes int, allowedWWW bool) biliHTTPResult {
	out := biliHTTPResult{code: "ok", bucket: "none"}
	cur := target
	referer := ""
	for hop := 0; hop <= maxBiliHops; hop++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, cur, nil)
		if err != nil {
			out.code, out.err = "neterr", err
			return out
		}
		for k, v := range headers {
			if k == "Referer" && referer != "" {
				continue
			}
			req.Header.Set(k, v)
		}
		if referer != "" {
			req.Header.Set("Referer", referer)
		}
		resp, err := cli.Do(req)
		if err != nil {
			out.code, out.err = biliNetCode(ctx, err), err
			return out
		}
		if resp.StatusCode >= 300 && resp.StatusCode < 400 {
			loc := resp.Header.Get("Location")
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4*1024))
			_ = resp.Body.Close()
			base, _ := url.Parse(cur)
			next, perr := url.Parse(strings.TrimSpace(loc))
			if perr != nil || next == nil {
				out.code, out.err = "foreign_redirect", errors.New("无效重定向 Location")
				return out
			}
			next = base.ResolveReference(next)
			out.hops++
			if cls := biliCheckFinalURL(next, allowedWWW); cls != "ok" {
				out.code, out.finalURL = cls, next
				return out
			}
			if hop == maxBiliHops {
				out.code, out.finalURL = "loop", next
				return out
			}
			referer = cur
			cur = next.String()
			continue
		}
		if resp.Request != nil && resp.Request.URL != nil {
			out.finalURL = resp.Request.URL
			if cls := biliCheckFinalURL(resp.Request.URL, allowedWWW); cls != "ok" {
				_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4*1024))
				_ = resp.Body.Close()
				out.code = cls
				return out
			}
		}
		body, trunc, rerr := biliReadBody(resp, maxBytes)
		out.status, out.body, out.truncated, out.bucket = resp.StatusCode, body, trunc, sizeBucket(len(body))
		lower := strings.ToLower(string(body))
		if biliWAFChallenge(lower) || resp.StatusCode == http.StatusPreconditionFailed {
			out.code = "challenge"
			if rerr != nil {
				out.err = rerr
			}
			return out
		}
		if rerr != nil {
			out.code, out.err = biliNetCode(ctx, rerr), rerr
			return out
		}
		switch resp.StatusCode {
		case http.StatusOK:
			out.code = "ok"
		case http.StatusTooManyRequests:
			out.code = "rate_limited"
		case http.StatusForbidden:
			out.code = "forbidden"
		case http.StatusNotFound:
			out.code = "http_404"
		default:
			// 3xx 到这一步代表重定向未被跟随（Location 缺失/非法），1xx/2xx 也是异常状态；
			// 统一归 http_error，由裁决层给出「接口返回异常 HTTP 状态」。
			out.code = "http_error"
		}
		return out
	}
	out.code = "loop"
	return out
}

func biliReadBody(resp *http.Response, maxBytes int) ([]byte, bool, error) {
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
	buf := make([]byte, 0, min(maxBytes+1, 32*1024))
	chunk := make([]byte, 16*1024)
	for len(buf) <= maxBytes {
		want := min(len(chunk), maxBytes+1-len(buf))
		n, err := reader.Read(chunk[:want])
		if n > 0 {
			buf = append(buf, chunk[:n]...)
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				if len(buf) > maxBytes {
					return buf[:maxBytes], true, nil
				}
				return buf, false, nil
			}
			if len(buf) > maxBytes {
				buf = buf[:maxBytes]
			}
			return buf, false, err
		}
	}
	return buf[:maxBytes], true, nil
}

// ---- B站自识别国家（x/web-interface/zone）：单飞、仅缓存成功映射、脱敏 ----

type biliZoneProbe struct {
	code   string // ok / other_cc / no_cc / challenge / rate_limited / forbidden / http_error / foreign_redirect / invalid_json / neterr / timeout / skip
	cc     string
	bucket string
	err    error
}

func (p biliZoneProbe) diagToken() string {
	code := p.code
	if code == "" {
		code = "skip"
	}
	return fmt.Sprintf("zone:%s.%s.%s", code, orDash(p.cc), orNone(p.bucket))
}

func biliCallingCodeToISO(raw string) (string, bool) {
	s := strings.TrimLeft(strings.TrimSpace(raw), "+")
	switch s {
	case "852":
		return "HK", true
	case "853":
		return "MO", true
	case "886":
		return "TW", true
	case "86":
		return "CN", true
	case "81":
		return "JP", true
	case "82":
		return "KR", true
	case "65":
		return "SG", true
	case "60":
		return "MY", true
	case "66":
		return "TH", true
	case "84":
		return "VN", true
	case "62":
		return "ID", true
	case "63":
		return "PH", true
	case "44":
		return "GB", true
	case "49":
		return "DE", true
	case "33":
		return "FR", true
	case "39":
		return "IT", true
	case "31":
		return "NL", true
	case "46":
		return "SE", true
	case "358":
		return "FI", true
	case "48":
		return "PL", true
	case "61":
		return "AU", true
	default:
		// 1（US/CA/加勒比）、7（RU/KZ）等共享区号不猜单一国家。
		return "", false
	}
}

func biliZoneCountryName(raw string) string {
	c := strings.Join(strings.Fields(strings.TrimSpace(raw)), "")
	switch c {
	case "香港", "中国香港", "中國香港", "HongKong", "hongkong":
		return "HK"
	case "澳门", "澳門", "中国澳门", "中國澳門", "Macau", "Macao", "macau", "macao":
		return "MO"
	case "台湾", "台灣", "中国台湾", "中國台灣", "Taiwan", "taiwan":
		return "TW"
	case "中国", "中國", "中国大陆", "中國大陸", "MainlandChina":
		return "CN"
	default:
		// 注意：绝不用 Contains("中国")，否则「中國台灣」「中国香港」会被误判成 CN。
		return ""
	}
}

func parseBiliZone(body []byte) (cc, code string) {
	var env struct {
		Code *int `json:"code"`
		Data *struct {
			CountryCode json.RawMessage `json:"country_code"`
			Country     string          `json:"country"`
		} `json:"data"`
	}
	if json.Unmarshal(body, &env) != nil || env.Code == nil {
		return "", "invalid_json"
	}
	switch *env.Code {
	case 0:
	case -352, -412:
		return "", "challenge"
	case -509, -799:
		return "", "rate_limited"
	default:
		return "", "no_cc"
	}
	if env.Data == nil {
		return "", "no_cc"
	}
	rawNum := strings.Trim(strings.TrimSpace(string(env.Data.CountryCode)), `"`)
	if rawNum != "" && rawNum != "null" && rawNum != "0" {
		if iso, ok := biliCallingCodeToISO(rawNum); ok {
			return iso, "ok"
		}
		if _, err := strconv.Atoi(rawNum); err == nil {
			return "", "other_cc"
		}
	}
	if iso := biliZoneCountryName(env.Data.Country); iso != "" {
		return iso, "ok"
	}
	return "", "no_cc"
}

func (e *SharedEnv) getBilibiliZone(ctx context.Context) biliZoneProbe {
	for {
		e.biliZoneMu.Lock()
		if e.biliZoneDone {
			p := biliZoneProbe{code: e.biliZoneCode, cc: e.biliZoneCC, bucket: e.biliZoneBucket}
			e.biliZoneMu.Unlock()
			return p
		}
		if pending := e.biliZonePending; pending != nil {
			e.biliZoneMu.Unlock()
			select {
			case <-pending:
				continue
			case <-ctx.Done():
				return biliZoneProbe{code: biliNetCode(ctx, ctx.Err()), bucket: "none", err: ctx.Err()}
			}
		}
		pending := make(chan struct{})
		e.biliZonePending = pending
		e.biliZoneMu.Unlock()

		p := e.fetchBilibiliZone(ctx)

		e.biliZoneMu.Lock()
		if p.code == "ok" || p.code == "other_cc" {
			e.biliZoneDone = true
			e.biliZoneCode = p.code
			e.biliZoneCC = p.cc
			e.biliZoneBucket = p.bucket
		}
		e.biliZonePending = nil
		close(pending)
		e.biliZoneMu.Unlock()
		return p
	}
}

func (e *SharedEnv) fetchBilibiliZone(ctx context.Context) biliZoneProbe {
	cli := newBiliNoRedirectClient(e.BrowserTransport())
	res := biliGet(ctx, cli, "https://api.bilibili.com/x/web-interface/zone", biliAPIHeaders("https://www.bilibili.com/"), maxBiliSmallBody, false)
	p := biliZoneProbe{code: res.code, bucket: res.bucket, err: res.err}
	if res.status == http.StatusPreconditionFailed {
		p.code = "challenge"
	}
	if res.code == "ok" || res.code == "forbidden" || res.code == "http_error" || res.code == "http_404" {
		trimmed := bytes.TrimSpace(res.body)
		if len(trimmed) == 0 || trimmed[0] != '{' {
			if res.code != "ok" {
				return p
			}
			p.code = "invalid_json"
			return p
		}
		cc, code := parseBiliZone(trimmed)
		if code == "invalid_json" && res.code != "ok" {
			return p
		}
		p.cc, p.code = cc, code
	}
	if p.code == "" {
		p.code = "no_cc"
	}
	return p
}

// ---- 匿名 buvid3 / buvid4 预热（失败不阻断，不记录值） ----

type biliWarmState struct {
	done chan struct{}
	once sync.Once
	mu   sync.Mutex
	code string
}

func newBiliWarmState() *biliWarmState { return &biliWarmState{done: make(chan struct{})} }

func (w *biliWarmState) start(ctx context.Context, cli *http.Client) {
	w.once.Do(func() {
		goSafe(func() {
			defer close(w.done)
			res := biliGet(ctx, cli, "https://api.bilibili.com/x/frontend/finger/spi", biliAPIHeaders("https://www.bilibili.com/"), maxBiliSmallBody, false)
			code := res.code
			if code == "ok" {
				var env struct {
					Code *int `json:"code"`
					Data struct {
						B3 string `json:"b_3"`
						B4 string `json:"b_4"`
					} `json:"data"`
				}
				if json.Unmarshal(res.body, &env) != nil || env.Code == nil {
					code = "invalid"
				} else if *env.Code == -352 || *env.Code == -412 {
					code = "challenge"
				} else if *env.Code != 0 {
					code = "business"
				} else {
					set := false
					for _, apiURL := range []string{"https://api.bilibili.com/", "https://www.bilibili.com/"} {
						u, _ := url.Parse(apiURL)
						var cs []*http.Cookie
						if reBiliBuvid.MatchString(env.Data.B3) {
							cs = append(cs, &http.Cookie{Name: "buvid3", Value: env.Data.B3, Domain: ".bilibili.com", Path: "/"})
						}
						if reBiliBuvid.MatchString(env.Data.B4) {
							cs = append(cs, &http.Cookie{Name: "buvid4", Value: env.Data.B4, Domain: ".bilibili.com", Path: "/"})
						}
						if len(cs) > 0 && cli.Jar != nil {
							cli.Jar.SetCookies(u, cs)
							set = true
						}
					}
					if set {
						code = "ok"
					} else {
						code = "no_buvid"
					}
				}
			}
			w.mu.Lock()
			w.code = code
			w.mu.Unlock()
		})
	})
}

func (w *biliWarmState) wait(ctx context.Context, d time.Duration) string {
	select {
	case <-w.done:
	case <-ctx.Done():
		return "skip"
	case <-time.After(d):
		return "pending"
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return orNone(w.code)
}

// ---- 分集与季元数据 ----

type biliIntFlag int // -1 缺失，0 false，1 true

func (f *biliIntFlag) UnmarshalJSON(b []byte) error {
	s := strings.Trim(strings.TrimSpace(string(b)), `"`)
	switch strings.ToLower(s) {
	case "1", "true":
		*f = 1
	case "0", "false":
		*f = 0
	default:
		*f = -1
	}
	return nil
}

type biliFlexInt64 int64

func (n *biliFlexInt64) UnmarshalJSON(b []byte) error {
	s := strings.Trim(strings.TrimSpace(string(b)), `"`)
	if s == "" || s == "null" {
		*n = 0
		return nil
	}
	v, err := strconv.ParseInt(s, 10, 64)
	if err != nil {
		*n = 0
		return nil
	}
	*n = biliFlexInt64(v)
	return nil
}

type biliEpisode struct {
	ID          int64
	AID         int64
	BVID        string
	CID         int64
	Badge       string
	SectionType int
	DurationMS  int64
	PubTime     int64
	MainList    bool
}

func (ep biliEpisode) published(now int64) bool {
	return ep.PubTime <= 0 || ep.PubTime <= now+300
}

func (ep biliEpisode) trailer() bool {
	b := strings.TrimSpace(ep.Badge)
	return ep.SectionType == 1 || b == "预告" || b == "預告" || b == "PV" || b == "Trailer"
}

func (ep biliEpisode) vipOrPaid() bool {
	b := strings.TrimSpace(ep.Badge)
	if b == "" || b == "限免" || b == "独家" || b == "獨家" || b == "bilibili出品" {
		return false
	}
	return strings.Contains(b, "会员") || strings.Contains(b, "會員") || strings.Contains(b, "付费") || strings.Contains(b, "付費") || strings.Contains(b, "抢先") || strings.Contains(b, "搶先") || strings.Contains(b, "VIP")
}

type biliSeasonProbe struct {
	code     string // ok / not_found / challenge / rate_limited / forbidden / http_error / foreign_redirect / invalid_json / business_error / neterr / timeout / skip
	bizCode  int
	seasonID int64
	scope    string
	areaLim  bool
	payment  bool
	eps      []biliEpisode
	bucket   string
	err      error
}

func (p biliSeasonProbe) diagToken(idx int) string {
	code := orNone(p.code)
	bc := "-"
	if p.bizCode != biliNoCode {
		bc = strconv.Itoa(p.bizCode)
	}
	ss := "-"
	if p.seasonID > 0 {
		ss = strconv.FormatInt(min(p.seasonID, 99999999), 10)
	}
	al := "f"
	if p.areaLim {
		al = "t"
	}
	free, vip := 0, 0
	for _, ep := range p.eps {
		if !ep.MainList || ep.trailer() {
			continue
		}
		if ep.vipOrPaid() {
			vip++
		} else {
			free++
		}
	}
	return fmt.Sprintf("ssn%d:%s.c%s.ss%s.%s.a%s.f%d.v%d.%s",
		idx, code, bc, ss, orNone(p.scope), al, min(free, 9), min(vip, 9), orNone(p.bucket))
}

func biliBusinessHTTPCode(httpCode string, biz int) string {
	if biz == -352 || biz == -412 {
		return "challenge"
	}
	if biz == -509 || biz == -799 {
		return "rate_limited"
	}
	if httpCode == "http_404" {
		return "http_error"
	}
	return httpCode
}

func probeBiliSeason(ctx context.Context, cli *http.Client, spec biliSeedSpec, referer string, now int64) biliSeasonProbe {
	q := "ep_id=" + spec.id
	if spec.kind == "ss" {
		q = "season_id=" + spec.id
	}
	res := biliGet(ctx, cli, "https://api.bilibili.com/pgc/view/web/season?"+q, biliAPIHeaders(referer), maxBiliSeasonBody, false)
	p := biliSeasonProbe{code: res.code, bizCode: biliNoCode, scope: "none", bucket: res.bucket, err: res.err}
	if res.code != "ok" && res.code != "forbidden" && res.code != "http_error" && res.code != "http_404" {
		return p
	}
	trimmed := bytes.TrimSpace(res.body)
	if len(trimmed) == 0 || trimmed[0] != '{' {
		if res.code == "ok" {
			p.code = "invalid_json"
		}
		return p
	}
	var env struct {
		Code   *int `json:"code"`
		Result *struct {
			SeasonID biliFlexInt64 `json:"season_id"`
			Title    string        `json:"title"`
			Rights   *struct {
				AreaLimit biliFlexInt64 `json:"area_limit"`
				IsPreview biliIntFlag   `json:"is_preview"`
			} `json:"rights"`
			Payment  json.RawMessage `json:"payment"`
			Episodes []struct {
				ID          biliFlexInt64 `json:"id"`
				AID         biliFlexInt64 `json:"aid"`
				BVID        string        `json:"bvid"`
				CID         biliFlexInt64 `json:"cid"`
				Badge       string        `json:"badge"`
				SectionType int           `json:"section_type"`
				Duration    biliFlexInt64 `json:"duration"`
				PubTime     biliFlexInt64 `json:"pub_time"`
			} `json:"episodes"`
			Section []struct {
				Type     int `json:"type"`
				Episodes []struct {
					ID          biliFlexInt64 `json:"id"`
					AID         biliFlexInt64 `json:"aid"`
					BVID        string        `json:"bvid"`
					CID         biliFlexInt64 `json:"cid"`
					Badge       string        `json:"badge"`
					SectionType int           `json:"section_type"`
					Duration    biliFlexInt64 `json:"duration"`
					PubTime     biliFlexInt64 `json:"pub_time"`
				} `json:"episodes"`
			} `json:"section"`
		} `json:"result"`
	}
	if json.Unmarshal(trimmed, &env) != nil || env.Code == nil {
		if res.code == "ok" {
			p.code = "invalid_json"
		}
		return p
	}
	p.bizCode = *env.Code
	switch *env.Code {
	case 0:
	case -404, 62002, 62004, 62012:
		p.code = "not_found"
		return p
	case -352, -412:
		p.code = "challenge"
		return p
	case -509, -799:
		p.code = "rate_limited"
		return p
	default:
		p.code = biliBusinessHTTPCode(res.code, *env.Code)
		if p.code == "ok" {
			p.code = "business_error"
		}
		return p
	}
	if env.Result == nil || env.Result.SeasonID <= 0 {
		p.code = "invalid_json"
		// 与 parseBiliPlayJSON 口径一致：响应被读满上限截断时额外挂 io.ErrUnexpectedEOF，
		// 让裁决层把它归入「传输失败/响应截断」而不是「真坏 JSON」，
		// 也才能走 isTransientNetError 的解锁项级重试（截断常见于限速掐断）。
		if res.truncated {
			p.err = io.ErrUnexpectedEOF
		}
		return p
	}
	p.code = "ok"
	p.seasonID = int64(env.Result.SeasonID)
	p.scope = biliTitleScope(env.Result.Title)
	if env.Result.Rights != nil {
		p.areaLim = env.Result.Rights.AreaLimit > 0
	}
	p.payment = len(env.Result.Payment) > 0 && string(env.Result.Payment) != "null"
	seen := make(map[int64]bool)
	add := func(id, aid, cid, dur, pub biliFlexInt64, bvid, badge string, secType int, main bool) {
		ep := biliEpisode{
			ID: int64(id), AID: int64(aid), BVID: strings.TrimSpace(bvid), CID: int64(cid),
			Badge: strings.TrimSpace(badge), SectionType: secType, DurationMS: int64(dur),
			PubTime: int64(pub), MainList: main,
		}
		if ep.ID <= 0 || seen[ep.ID] || ep.trailer() || !ep.published(now) {
			return
		}
		seen[ep.ID] = true
		p.eps = append(p.eps, ep)
	}
	for _, e := range env.Result.Episodes {
		add(e.ID, e.AID, e.CID, e.Duration, e.PubTime, e.BVID, e.Badge, e.SectionType, true)
	}
	for _, sec := range env.Result.Section {
		if sec.Type == 5 {
			continue // 次元发电机采访等非正片板块（yutto / BBDown）
		}
		for _, e := range sec.Episodes {
			add(e.ID, e.AID, e.CID, e.Duration, e.PubTime, e.BVID, e.Badge, e.SectionType, false)
		}
	}
	return p
}

func chooseBiliEpisode(eps []biliEpisode, pinned int64, spec biliSeedSpec) (ep biliEpisode, sibling, vipMeta bool) {
	var pinnedEP *biliEpisode
	var firstFreeMain *biliEpisode
	var firstFreeAny *biliEpisode
	var firstMain *biliEpisode
	var firstAny *biliEpisode
	for i := range eps {
		e := &eps[i]
		if e.ID == pinned {
			pinnedEP = e
		}
		if e.CID <= 0 && e.ID <= 0 {
			continue
		}
		if firstAny == nil {
			firstAny = e
		}
		if e.MainList {
			if firstMain == nil {
				firstMain = e
			}
			if !e.vipOrPaid() && firstFreeMain == nil {
				firstFreeMain = e
			}
		}
		if !e.vipOrPaid() && firstFreeAny == nil {
			firstFreeAny = e
		}
	}
	if pinnedEP != nil && !pinnedEP.vipOrPaid() {
		return *pinnedEP, false, false
	}
	if firstFreeMain != nil {
		chosen := *firstFreeMain
		return chosen, pinned == 0 || chosen.ID != pinned, false
	}
	if firstFreeAny != nil {
		chosen := *firstFreeAny
		return chosen, pinned == 0 || chosen.ID != pinned, false
	}
	if pinnedEP != nil {
		return *pinnedEP, false, true
	}
	if firstMain != nil {
		chosen := *firstMain
		return chosen, pinned == 0 || chosen.ID != pinned, chosen.vipOrPaid()
	}
	if firstAny != nil {
		chosen := *firstAny
		return chosen, pinned == 0 || chosen.ID != pinned, chosen.vipOrPaid()
	}
	if spec.kind == "ep" && reBiliDigits.MatchString(spec.id) {
		id, _ := strconv.ParseInt(spec.id, 10, 64)
		aid, _ := strconv.ParseInt(spec.avid, 10, 64)
		return biliEpisode{ID: id, AID: aid}, false, false
	}
	return biliEpisode{}, false, false
}

// ---- 播放响应（v2 / v1 / SSR 统一解包） ----

type biliPlayProbe struct {
	code      string // whole / preview / area_block / paywall / login_required / not_found / risk_control / rate_limited / forbidden / http_error / foreign_redirect / invalid_json / no_stream / business_error / neterr / timeout / skip / none
	bizCode   int
	detail    string // whole / preview / none / -
	reason    string // AREA / VIP / PAY / LOGIN / DRM / OTHER / NONE / -
	videos    int
	many      bool
	areaPanel int // -1 无 AreaLimitPanel，0 is_block=false，1 is_block=true
	format    string
	bucket    string
	err       error
}

func emptyBiliPlay() biliPlayProbe {
	return biliPlayProbe{code: "none", bizCode: biliNoCode, detail: "-", reason: "-", areaPanel: -1, format: "-", bucket: "none"}
}

func (p biliPlayProbe) diagToken(idx int) string {
	code := orNone(p.code)
	bc := "-"
	if p.bizCode != biliNoCode {
		bc = strconv.Itoa(p.bizCode)
	}
	ap := "-"
	if p.areaPanel == 0 || p.areaPanel == 1 {
		ap = strconv.Itoa(p.areaPanel)
	}
	v := strconv.Itoa(min(p.videos, 9))
	if p.many {
		v = "+"
	}
	return fmt.Sprintf("pl%d:%s.c%s.d%s.r%s.v%s.a%s.f%s.%s",
		idx, code, bc, orNone(p.detail), orNone(p.reason), v, ap, orNone(p.format), orNone(p.bucket))
}

type biliPlayJSON struct {
	Code      *int          `json:"code"`
	Message   string        `json:"message"`
	Msg       string        `json:"msg"`
	Raw       *biliPlayJSON `json:"raw"`
	Data      *biliPlayJSON `json:"data"`
	Result    *biliPlayJSON `json:"result"`
	PlayCheck *struct {
		PlayDetail      string `json:"play_detail"`
		LimitPlayReason string `json:"limit_play_reason"`
	} `json:"play_check"`
	PlayVideoType string `json:"play_video_type"`
	Plugins       []struct {
		Name   string `json:"name"`
		Config *struct {
			IsBlock *biliIntFlag `json:"is_block"`
		} `json:"config"`
	} `json:"plugins"`
	Dialog *struct {
		Code biliFlexInt64 `json:"code"`
		Type string        `json:"type"`
		Msg  string        `json:"msg"`
	} `json:"dialog"`
	ViewInfo *struct {
		Dialog *struct {
			Type string `json:"type"`
			Msg  string `json:"msg"`
		} `json:"dialog"`
	} `json:"view_info"`
	VideoInfo *biliVideoInfo `json:"video_info"`

	// v1 / video_info 直接承载的字段（指针区分缺失与显式 0）
	IsPreview  *biliIntFlag  `json:"is_preview"`
	IsDRM      *biliIntFlag  `json:"is_drm"`
	TimeLength biliFlexInt64 `json:"timelength"`
	Status     biliFlexInt64 `json:"status"`
	Dash       *struct {
		Duration biliFlexInt64 `json:"duration"`
		Video    []struct {
			BaseURL   string   `json:"base_url"`
			BaseUrl   string   `json:"baseUrl"`
			BackupURL []string `json:"backup_url"`
			BackupUrl []string `json:"backupUrl"`
		} `json:"video"`
	} `json:"dash"`
	DURL []struct {
		URL    string        `json:"url"`
		Length biliFlexInt64 `json:"length"`
	} `json:"durl"`
	FLVInfo json.RawMessage `json:"flv_info"`
}

type biliVideoInfo = biliPlayJSON

func countBiliVideoStreams(v *biliPlayJSON) (int, bool) {
	if v == nil {
		return 0, false
	}
	n := 0
	if v.Dash != nil {
		for _, tr := range v.Dash.Video {
			ok := strings.TrimSpace(tr.BaseURL) != "" || strings.TrimSpace(tr.BaseUrl) != ""
			if !ok {
				for _, b := range tr.BackupURL {
					if strings.TrimSpace(b) != "" {
						ok = true
						break
					}
				}
			}
			if !ok {
				for _, b := range tr.BackupUrl {
					if strings.TrimSpace(b) != "" {
						ok = true
						break
					}
				}
			}
			if ok {
				n++
			}
		}
	}
	if n == 0 {
		for _, d := range v.DURL {
			if strings.TrimSpace(d.URL) != "" {
				n++
			}
		}
	}
	return min(n, 9), n > 9
}

func parseBiliPlayJSON(body []byte, format string, ep biliEpisode, truncated bool) biliPlayProbe {
	p := emptyBiliPlay()
	p.format = format
	p.bucket = sizeBucket(len(body))
	var root biliPlayJSON
	if json.Unmarshal(body, &root) != nil {
		p.code = "invalid_json"
		if truncated {
			p.err = io.ErrUnexpectedEOF
		}
		return p
	}

	outerCode := root.Code
	msgs := []string{root.Message, root.Msg}
	node := &root
	// playurlSSRData 三种已知包裹：result / raw(.data) / data(.result)（yt-dlp）。
	if node.Raw != nil {
		node = node.Raw
		msgs = append(msgs, node.Message, node.Msg)
	}
	if node.Data != nil {
		node = node.Data
		msgs = append(msgs, node.Message, node.Msg)
	}
	if node.Code != nil {
		p.bizCode = *node.Code
	} else if outerCode != nil {
		p.bizCode = *outerCode
	} else if node.Result != nil {
		node = node.Result
		if node.Code != nil {
			p.bizCode = *node.Code
		}
	} else {
		p.code = "invalid_json"
		return p
	}
	if node.Result != nil {
		node = node.Result
		msgs = append(msgs, node.Message, node.Msg)
		if node.Code != nil && p.bizCode == biliNoCode {
			p.bizCode = *node.Code
		}
	}
	msgs = append(msgs, node.Message, node.Msg)
	if node.Dialog != nil {
		msgs = append(msgs, node.Dialog.Msg)
	}
	if node.ViewInfo != nil && node.ViewInfo.Dialog != nil {
		msgs = append(msgs, node.ViewInfo.Dialog.Msg)
	}

	if node.PlayCheck != nil {
		p.reason = biliLimitReasonBucket(node.PlayCheck.LimitPlayReason)
	}
	p.detail = biliPlayDetailBucket(func() string {
		if node.PlayCheck != nil {
			return node.PlayCheck.PlayDetail
		}
		return ""
	}(), node.PlayVideoType)
	for _, list := range [][]struct {
		Name   string `json:"name"`
		Config *struct {
			IsBlock *biliIntFlag `json:"is_block"`
		} `json:"config"`
	}{root.Plugins, node.Plugins} {
		for _, pl := range list {
			if pl.Name != "AreaLimitPanel" {
				continue
			}
			p.areaPanel = 0
			if pl.Config != nil && pl.Config.IsBlock != nil && *pl.Config.IsBlock == 1 {
				p.areaPanel = 1
			}
		}
	}

	vi := node.VideoInfo
	if vi == nil {
		vi = node
	} else {
		msgs = append(msgs, vi.Message, vi.Msg)
	}
	joinedMsg := strings.Join(msgs, " ")
	biz := p.bizCode
	if p.reason == "" {
		p.reason = "NONE"
	}

	if p.areaPanel == 1 || p.reason == "AREA" || biliRegionDeniedCopy(joinedMsg) {
		p.code = "area_block"
		return p
	}

	payDialog := (node.Dialog != nil && strings.EqualFold(node.Dialog.Type, "pay")) ||
		(node.ViewInfo != nil && node.ViewInfo.Dialog != nil && strings.EqualFold(node.ViewInfo.Dialog.Type, "pay"))
	if biz != biliNoCode && biz != 0 {
		switch biz {
		case -352, -412:
			p.code = "risk_control"
		case -509, -799:
			p.code = "rate_limited"
		case -101:
			p.code = "login_required"
		case -404, 62002, 62004, 62012:
			p.code = "not_found"
		case -400:
			p.code = "business_error"
		case -403:
			p.code = "paywall"
		case -10403, 6002003, 10015001, 10004001, 10003003:
			if biliEntitlementMsg(joinedMsg) || payDialog || p.areaPanel == 0 || p.reason == "VIP" || p.reason == "PAY" || p.reason == "LOGIN" {
				p.code = "paywall"
			} else {
				// 裸 -10403 无地区文案且无 AreaLimitPanel：可能是会员/权限，不单独判 ×。
				p.code = "business_error"
			}
		default:
			if biliEntitlementMsg(joinedMsg) || payDialog {
				p.code = "paywall"
			} else {
				p.code = "business_error"
			}
		}
		return p
	}
	if biz == biliNoCode {
		// SSR 壳只有 plugins / play_check、没有 code 与 video_info 时，只在明确信号下采用。
		if p.areaPanel == 0 && p.detail == "-" && p.reason == "NONE" {
			p.code = "invalid_json"
		} else if p.detail == "preview" || p.reason == "VIP" || p.reason == "PAY" || payDialog {
			p.code = "preview"
		} else {
			p.code = "no_stream"
		}
		return p
	}

	isPrev := vi.IsPreview != nil && *vi.IsPreview == 1
	if payDialog || (biliEntitlementMsg(joinedMsg) && vi.TimeLength <= 0 && p.detail != "whole") {
		if p.detail == "preview" || isPrev || payDialog {
			p.code = "preview"
		} else {
			p.code = "paywall"
		}
		return p
	}
	if p.reason == "VIP" || p.reason == "PAY" || p.reason == "LOGIN" || p.reason == "AREA" {
		if p.detail == "preview" || isPrev {
			p.code = "preview"
		} else {
			p.code = "paywall"
		}
		return p
	}
	if p.detail == "preview" || isPrev {
		p.code = "preview"
		return p
	}
	videos, many := countBiliVideoStreams(vi)
	p.videos, p.many = videos, many
	if p.detail == "none" || p.reason == "DRM" || vi.IsDRM != nil && *vi.IsDRM == 1 && p.detail != "whole" || videos == 0 {
		p.code = "no_stream"
		return p
	}
	explicitWhole := p.detail == "whole"
	notPreview := vi.IsPreview != nil && *vi.IsPreview == 0
	if !explicitWhole && !notPreview {
		p.code = "no_stream"
		return p
	}
	// 仅有 durl / 短 DASH 且缺 PLAY_WHOLE 时，用分集时长拦截「is_preview 缺失或为 0 的付费试看残片」（yutto#585）。
	// 内置样本均为约 24 分钟 TV 单集；若分集时长未知且仅有 <10 分钟 durl、无 PLAY_WHOLE，同样按试看残片处理。
	tl := int64(vi.TimeLength)
	if tl <= 0 && vi.Dash != nil && vi.Dash.Duration > 0 {
		tl = int64(vi.Dash.Duration) * 1000
	}
	if !explicitWhole && tl > 0 {
		if ep.DurationMS >= 10*60*1000 && tl < ep.DurationMS/2 {
			p.code = "preview"
			return p
		}
		if ep.DurationMS <= 0 && vi.Dash == nil && tl < 10*60*1000 {
			p.code = "preview"
			return p
		}
	}
	p.code = "whole"
	return p
}

func biliPlayURL(path string, ep biliEpisode, seasonID int64, withCID bool) string {
	q := url.Values{}
	q.Set("qn", "32")
	q.Set("fnver", "0")
	q.Set("fnval", "16")
	q.Set("fourk", "0")
	q.Set("otype", "json")
	if ep.AID > 0 {
		q.Set("avid", strconv.FormatInt(ep.AID, 10))
	}
	if reBiliBVID.MatchString(ep.BVID) {
		q.Set("bvid", ep.BVID)
	}
	if withCID && ep.CID > 0 {
		q.Set("cid", strconv.FormatInt(ep.CID, 10))
	}
	if ep.ID > 0 {
		q.Set("ep_id", strconv.FormatInt(ep.ID, 10))
	}
	if seasonID > 0 {
		q.Set("season_id", strconv.FormatInt(seasonID, 10))
	}
	q.Set("module", "bangumi")
	q.Set("session", randomBiliSession())
	return "https://api.bilibili.com" + path + "?" + q.Encode()
}

func biliFetchPlayOnce(ctx context.Context, cli *http.Client, path string, ep biliEpisode, seasonID int64, withCID bool, format, referer string) (biliPlayProbe, biliHTTPResult) {
	res := biliGet(ctx, cli, biliPlayURL(path, ep, seasonID, withCID), biliAPIHeaders(referer), maxBiliPlayBody, false)
	p := emptyBiliPlay()
	p.format = format
	p.bucket = res.bucket
	p.err = res.err
	if res.code == "ok" {
		p = parseBiliPlayJSON(res.body, format, ep, res.truncated)
		if p.code == "invalid_json" && p.err == nil && res.truncated {
			p.err = io.ErrUnexpectedEOF
		}
		return p, res
	}
	trimmed := bytes.TrimSpace(res.body)
	if (res.code == "forbidden" || res.code == "http_error" || res.code == "http_404") && len(trimmed) > 0 && trimmed[0] == '{' {
		var head struct {
			Code *int `json:"code"`
		}
		if json.Unmarshal(trimmed, &head) == nil && head.Code != nil && *head.Code != 0 {
			p = parseBiliPlayJSON(trimmed, format, ep, res.truncated)
			return p, res
		}
	}
	switch res.code {
	case "challenge":
		p.code = "risk_control"
	case "http_404":
		p.code = "http_error"
	default:
		p.code = res.code
	}
	return p, res
}

func probeBiliPlay(ctx context.Context, cli *http.Client, ep biliEpisode, seasonID int64, referer string, warm *biliWarmState) biliPlayProbe {
	if warm != nil {
		warm.wait(ctx, biliWarmWait)
	}
	p, res := biliFetchPlayOnce(ctx, cli, "/pgc/player/web/v2/playurl", ep, seasonID, true, "v2", referer)
	if ctx.Err() != nil || p.code == "neterr" || p.code == "timeout" || p.code == "skip" || res.code == "foreign_redirect" {
		return p
	}
	// 带动态 cid 的 -400 可能是分集换源：去掉 cid 由 ep_id 重新解析一次。
	if p.code == "business_error" && p.bizCode == -400 && ep.CID > 0 && ep.ID > 0 {
		if retry, _ := biliFetchPlayOnce(ctx, cli, "/pgc/player/web/v2/playurl", ep, seasonID, false, "v2", referer); retry.code != "none" {
			return retry
		}
	}
	// 仅 HTTP 404（路由缺失）或 code=0 但无 DASH 且带 flv_info 时回退 legacy（MangMax bili-kernel）。
	hasFLV := len(res.body) > 0 && bytes.Contains(res.body, []byte(`"flv_info"`)) && !bytes.Contains(res.body, []byte(`"flv_info":null`))
	if res.code == "http_404" || (p.code == "no_stream" && hasFLV) {
		if legacy, lres := biliFetchPlayOnce(ctx, cli, "/pgc/player/web/playurl", ep, seasonID, true, "v1", referer); legacy.code != "none" {
			if lres.code == "http_404" && p.code != "no_stream" {
				return p
			}
			return legacy
		}
	}
	return p
}

// ---- 播放页（SSR / Next.js / __INITIAL_STATE__ / 去脚本可见文案） ----

type biliPageProbe struct {
	code      string // ok / challenge / rate_limited / forbidden / http_error / foreign_redirect / signin_redirect / loop / neterr / timeout / skip
	hops      int
	areaPanel int // -1 / 0 / 1
	areaCopy  bool
	vipCopy   bool
	scope     string
	seasonID  int64
	ep        biliEpisode
	ssr       biliPlayProbe
	ssrSource string
	bucket    string
	err       error
}

func emptyBiliPage() biliPageProbe {
	return biliPageProbe{code: "skip", areaPanel: -1, scope: "none", ssr: emptyBiliPlay(), ssrSource: "none", bucket: "none"}
}

func (p biliPageProbe) diagToken(idx int) string {
	ap := "-"
	if p.areaPanel == 0 || p.areaPanel == 1 {
		ap = strconv.Itoa(p.areaPanel)
	}
	ac, vc := 0, 0
	if p.areaCopy {
		ac = 1
	}
	if p.vipCopy {
		vc = 1
	}
	ss := "-"
	if p.seasonID > 0 {
		ss = strconv.FormatInt(min(p.seasonID, 99999999), 10)
	}
	return fmt.Sprintf("pg%d:%s.h%d.b%s.%s.ss%s.s%s.c%d%d.%s",
		idx, orNone(p.code), min(p.hops, 9), ap, orNone(p.scope), ss, orNone(p.ssrSource), ac, vc, orNone(p.bucket))
}

func biliDecodeAssignedJSON(body []byte, re *regexp.Regexp) (json.RawMessage, bool) {
	loc := re.FindIndex(body)
	if loc == nil {
		return nil, false
	}
	rest := bytes.TrimSpace(body[loc[1]:])
	if len(rest) == 0 || rest[0] != '{' {
		return nil, false
	}
	dec := json.NewDecoder(bytes.NewReader(rest))
	var raw json.RawMessage
	if err := dec.Decode(&raw); err != nil || len(raw) == 0 {
		return nil, false
	}
	return raw, true
}

func biliScriptByID(body []byte, wantID string) []byte {
	for off := 0; off < len(body); {
		loc := reBiliScriptOpen.FindIndex(body[off:])
		if loc == nil {
			return nil
		}
		openEnd := off + loc[1]
		m := reBiliScriptID.FindSubmatch(body[off+loc[0] : openEnd])
		id := ""
		if len(m) > 0 {
			for i := 1; i <= 3; i++ {
				if len(m[i]) > 0 {
					id = string(m[i])
					break
				}
			}
		}
		endLoc := reBiliScriptEnd.FindIndex(body[openEnd:])
		if endLoc == nil {
			return nil
		}
		if strings.EqualFold(strings.TrimSpace(id), wantID) {
			return body[openEnd : openEnd+endLoc[0]]
		}
		off = openEnd + endLoc[1]
	}
	return nil
}

func biliVisibleText(body []byte) string {
	stripped := reBiliStripBlock.ReplaceAll(body, []byte(" "))
	stripped = reBiliTags.ReplaceAll(stripped, []byte(" "))
	return strings.Join(strings.Fields(html.UnescapeString(string(stripped))), " ")
}

func parseBiliPage(body []byte, finalURL *url.URL, res biliHTTPResult) biliPageProbe {
	p := emptyBiliPage()
	p.code, p.hops, p.bucket = "ok", res.hops, res.bucket
	if m := reBiliTitle.FindSubmatch(body); len(m) > 1 {
		p.scope = biliTitleScope(string(m[1]))
	}
	if finalURL != nil {
		if m := reBiliFinalEP.FindStringSubmatch(finalURL.Path); len(m) > 1 {
			p.ep.ID, _ = strconv.ParseInt(m[1], 10, 64)
		}
	}

	hasInit, hasSSR, hasNext := false, false, false
	if raw, ok := biliDecodeAssignedJSON(body, reBiliInitAssign); ok {
		var st struct {
			MediaInfo *struct {
				SeasonID biliFlexInt64 `json:"season_id"`
				Title    string        `json:"title"`
			} `json:"mediaInfo"`
			EpInfo *struct {
				ID       biliFlexInt64 `json:"id"`
				AID      biliFlexInt64 `json:"aid"`
				CID      biliFlexInt64 `json:"cid"`
				BVID     string        `json:"bvid"`
				Badge    string        `json:"badge"`
				Duration biliFlexInt64 `json:"duration"`
			} `json:"epInfo"`
		}
		if json.Unmarshal(raw, &st) == nil {
			if st.MediaInfo != nil {
				hasInit = true
				if p.seasonID == 0 {
					p.seasonID = int64(st.MediaInfo.SeasonID)
				}
				if p.scope == "none" {
					p.scope = biliTitleScope(st.MediaInfo.Title)
				}
			}
			if st.EpInfo != nil && st.EpInfo.ID > 0 {
				hasInit = true
				p.ep = biliEpisode{ID: int64(st.EpInfo.ID), AID: int64(st.EpInfo.AID), CID: int64(st.EpInfo.CID), BVID: strings.TrimSpace(st.EpInfo.BVID), Badge: strings.TrimSpace(st.EpInfo.Badge), DurationMS: int64(st.EpInfo.Duration), MainList: true}
			}
		}
	}

	if nextRaw := biliScriptByID(body, "__NEXT_DATA__"); len(nextRaw) > 0 {
		var next struct {
			Props struct {
				PageProps struct {
					DehydratedState struct {
						Queries []struct {
							QueryKey []json.RawMessage `json:"queryKey"`
							State    struct {
								Data struct {
									SeasonID biliFlexInt64 `json:"season_id"`
									Title    string        `json:"title"`
									Episodes []struct {
										ID          biliFlexInt64 `json:"id"`
										EpID        biliFlexInt64 `json:"ep_id"`
										AID         biliFlexInt64 `json:"aid"`
										CID         biliFlexInt64 `json:"cid"`
										BVID        string        `json:"bvid"`
										Badge       string        `json:"badge"`
										SectionType int           `json:"section_type"`
										Duration    biliFlexInt64 `json:"duration"`
										PubTime     biliFlexInt64 `json:"pub_time"`
									} `json:"episodes"`
								} `json:"data"`
							} `json:"state"`
						} `json:"queries"`
					} `json:"dehydratedState"`
				} `json:"pageProps"`
			} `json:"props"`
		}
		if json.Unmarshal(nextRaw, &next) == nil {
			for _, q := range next.Props.PageProps.DehydratedState.Queries {
				if len(q.QueryKey) == 0 || string(q.QueryKey[0]) != `"pgc/view/web/simple/season"` {
					continue
				}
				d := q.State.Data
				if d.SeasonID <= 0 {
					continue
				}
				if p.seasonID == 0 {
					p.seasonID = int64(d.SeasonID)
				}
				if p.scope == "none" {
					p.scope = biliTitleScope(d.Title)
				}
				hasNext = true
				if p.ep.ID > 0 && p.ep.DurationMS == 0 {
					for _, e := range d.Episodes {
						if int64(e.ID) == p.ep.ID || int64(e.EpID) == p.ep.ID {
							if p.ep.AID == 0 {
								p.ep.AID = int64(e.AID)
							}
							if p.ep.CID == 0 {
								p.ep.CID = int64(e.CID)
							}
							if p.ep.BVID == "" {
								p.ep.BVID = strings.TrimSpace(e.BVID)
							}
							p.ep.Badge = strings.TrimSpace(e.Badge)
							p.ep.DurationMS = int64(e.Duration)
							break
						}
					}
				}
				break
			}
		}
	}

	if raw, ok := biliDecodeAssignedJSON(body, reBiliSSRAssign); ok {
		ssr := parseBiliPlayJSON(raw, "ssr", p.ep, false)
		if ssr.code != "invalid_json" || ssr.areaPanel != -1 || ssr.bizCode != biliNoCode {
			hasSSR = true
			p.ssr = ssr
			p.areaPanel = ssr.areaPanel
			if ssr.code == "preview" {
				p.vipCopy = true
			}
		}
	}

	switch {
	case hasSSR && hasNext:
		p.ssrSource = "ssr_next"
	case hasSSR:
		p.ssrSource = "ssr"
	case hasNext:
		p.ssrSource = "next"
	case hasInit:
		p.ssrSource = "init"
	}

	trimmed := bytes.TrimSpace(body)
	if len(trimmed) > 0 && trimmed[0] == '<' {
		visible := biliVisibleText(body)
		if biliRegionDeniedCopy(visible) {
			p.areaCopy = true
		}
		if biliEntitlementVisibleCopy(visible) {
			p.vipCopy = true
		}
	}
	return p
}

func probeBiliPage(ctx context.Context, cli *http.Client, spec biliSeedSpec) biliPageProbe {
	target := "https://www.bilibili.com/bangumi/play/" + spec.kind + spec.id
	res := biliGet(ctx, cli, target, biliPageHeaders("https://www.bilibili.com/"), maxBiliPageBody, true)
	p := emptyBiliPage()
	p.code, p.hops, p.bucket, p.err = res.code, res.hops, res.bucket, res.err
	if res.code != "ok" {
		return p
	}
	return parseBiliPage(res.body, res.finalURL, res)
}

// ---- 单种子编排与总判定 ----

type biliSeedResult struct {
	idx       int
	spec      biliSeedSpec
	scope     string
	mismatch  bool
	metaScope bool
	season    biliSeasonProbe
	page      biliPageProbe
	play      biliPlayProbe
	ep        biliEpisode
	sibling   bool
	areaLim   bool
	vipMeta   bool
}

func (s biliSeedResult) tokens() []string {
	toks := []string{s.season.diagToken(s.idx), s.page.diagToken(s.idx)}
	if s.sibling {
		pl := s.play
		if pl.format == "v2" {
			pl.format = "v2s"
		} else if pl.format == "v1" {
			pl.format = "v1s"
		}
		toks = append(toks, pl.diagToken(s.idx))
	} else {
		toks = append(toks, s.play.diagToken(s.idx))
	}
	return toks
}

func probeBiliSeed(ctx context.Context, cli *http.Client, idx int, spec biliSeedSpec, column string, warm *biliWarmState) biliSeedResult {
	out := biliSeedResult{
		idx: idx, spec: spec, scope: spec.declared,
		season: biliSeasonProbe{code: "skip", bizCode: biliNoCode, scope: "none", bucket: "none"},
		page:   emptyBiliPage(),
		play:   emptyBiliPlay(),
	}
	referer := "https://www.bilibili.com/bangumi/play/" + spec.kind + spec.id
	now := time.Now().Unix()
	type ssnRes struct {
		kind string
		ssn  biliSeasonProbe
		pg   biliPageProbe
	}
	ch := make(chan ssnRes, 2)
	goSafeSend(ch, ssnRes{kind: "ssn"}, func() ssnRes {
		return ssnRes{kind: "ssn", ssn: probeBiliSeason(ctx, cli, spec, referer, now)}
	})
	goSafeSend(ch, ssnRes{kind: "pg"}, func() ssnRes {
		return ssnRes{kind: "pg", pg: probeBiliPage(ctx, cli, spec)}
	})
	for range 2 {
		r := <-ch
		if r.kind == "ssn" {
			out.season = r.ssn
		} else {
			out.page = r.pg
		}
	}

	metaScope := "none"
	if out.page.scope != "none" {
		metaScope = out.page.scope
	} else if out.season.scope != "none" {
		metaScope = out.season.scope
	}
	if metaScope != "none" {
		out.scope = metaScope
		out.metaScope = true
		out.mismatch = !biliScopeFits(metaScope, column)
	} else if spec.declared == column || (column == "hkmctw" && spec.declared == "hkmctw") {
		out.mismatch = false
	} else {
		out.mismatch = !biliScopeFits(spec.declared, column)
	}

	seasonID := out.season.seasonID
	if seasonID == 0 {
		seasonID = out.page.seasonID
	}
	out.areaLim = out.season.areaLim

	// 合并 season 正片与页面 epInfo（供 season 被地区隐藏但页面仍给出 epInfo 的情况）。
	eps := out.season.eps
	if out.page.ep.ID > 0 {
		found := false
		for _, e := range eps {
			if e.ID == out.page.ep.ID {
				found = true
				break
			}
		}
		if !found {
			eps = append([]biliEpisode{out.page.ep}, eps...)
		}
	}
	var pinned int64
	if spec.kind == "ep" {
		pinned, _ = strconv.ParseInt(spec.id, 10, 64)
	}
	if pinned == 0 && out.page.ep.ID > 0 {
		pinned = out.page.ep.ID
	}
	ep, sibling, vipMeta := chooseBiliEpisode(eps, pinned, spec)
	if ep.AID == 0 && spec.kind == "ep" && strconv.FormatInt(ep.ID, 10) == spec.id {
		ep.AID, _ = strconv.ParseInt(spec.avid, 10, 64)
	}
	out.ep, out.sibling, out.vipMeta = ep, sibling, vipMeta
	if out.season.payment && ep.ID != 0 {
		// payment 只作旁证，不把限免/免费首集直接当 VIP。
		if ep.vipOrPaid() {
			out.vipMeta = true
		}
	}

	// 未切换分集时：浏览器同页 SSR 对 whole / area_block / preview / paywall 已给出同集结论，直接采用；
	// SSR 缺失、仅 no_stream / business_error 或切换到同季免费分集时，补一次只读 v2/playurl。
	if !sibling && ep.ID != 0 && out.page.ssr.code != "none" && (out.page.ep.ID == 0 || out.page.ep.ID == ep.ID) {
		switch out.page.ssr.code {
		case "whole", "area_block", "preview", "paywall":
			out.play = out.page.ssr
			return out
		}
	}
	if ep.ID <= 0 && ep.CID <= 0 {
		out.play = emptyBiliPlay()
		out.play.code = "skip"
		return out
	}
	if ctx.Err() != nil {
		out.play.code = biliNetCode(ctx, ctx.Err())
		out.play.err = ctx.Err()
		return out
	}
	out.play = probeBiliPlay(ctx, cli, ep, seasonID, referer, warm)
	return out
}

func detectBilibiliColumn(ctx context.Context, env *SharedEnv, column string) Result {
	cli := newBiliNoRedirectClient(env.BrowserTransport())
	seeds := biliHKMCTWSeeds
	if column == "tw" {
		seeds = biliTWSeeds
	}
	workCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	warm := newBiliWarmState()
	warm.start(workCtx, cli)
	zoneCh := make(chan biliZoneProbe, 1)
	go func() { zoneCh <- env.getBilibiliZone(workCtx) }()

	runWave := func(idxs []int) []biliSeedResult {
		type indexed struct {
			pos int
			res biliSeedResult
		}
		ch := make(chan indexed, len(idxs))
		for pos, i := range idxs {
			goSafeSend(ch, indexed{pos: pos}, func() indexed {
				return indexed{pos: pos, res: probeBiliSeed(workCtx, cli, i+1, seeds[i], column, warm)}
			})
		}
		res := make([]biliSeedResult, len(idxs))
		for range idxs {
			item := <-ch
			res[item.pos] = item.res
		}
		return res
	}

	firstWave := []int{0}
	if len(seeds) > 1 {
		firstWave = append(firstWave, 1)
	}
	results := runWave(firstWave)
	if biliNeedsSecondWave(results) && len(seeds) > 2 && workCtx.Err() == nil {
		results = append(results, runWave([]int{2})...)
	}

	prelim := evaluateBilibili(workCtx, column, results, biliZoneProbe{code: "skip"})
	wait := biliZoneFastWait
	if prelim.Status == StatusUnlocked || prelim.Reason == "entitlement_unverified" {
		wait = biliZoneGrace
	}
	var zone biliZoneProbe
	timer := time.NewTimer(wait)
	defer timer.Stop()
	select {
	case zone = <-zoneCh:
	case <-timer.C:
		cancel()
		select {
		case zone = <-zoneCh:
		case <-time.After(50 * time.Millisecond):
			zone = biliZoneProbe{code: "skip", bucket: "none"}
		}
	}
	cancel()
	return evaluateBilibili(ctx, column, results, zone)
}

// biliNeedsSecondWave 仅在首波无任何定论、且未遇风控/限流/外跳/传输故障时补探第三样本。
func biliNeedsSecondWave(results []biliSeedResult) bool {
	inconclusive := false
	for _, s := range results {
		if s.mismatch {
			inconclusive = true
			continue
		}
		switch s.play.code {
		case "whole", "area_block":
			return false
		case "preview", "paywall", "not_found", "no_stream", "business_error", "invalid_json", "skip", "none":
			inconclusive = true
		case "risk_control", "rate_limited", "forbidden", "foreign_redirect", "http_error", "neterr", "timeout":
			if s.page.code == "ok" && s.page.areaCopy && s.metaScope {
				inconclusive = true
				continue
			}
			return false
		default:
			inconclusive = true
		}
	}
	return inconclusive
}

func biliVIPPreviewCorroborated(s biliSeedResult, zone biliZoneProbe, column string) bool {
	if biliZoneFits(zone.cc, column) {
		return true
	}
	if zone.code == "ok" && zone.cc != "" && !biliZoneFits(zone.cc, column) {
		// B站自识别明确在范围外（如 US）时，单靠匿名试看不足以证明地区已放行。
		return false
	}
	if !s.metaScope || !biliScopeFits(s.scope, column) {
		return false
	}
	if s.page.areaPanel == 0 {
		return true
	}
	if s.page.vipCopy && (s.areaLim || s.vipMeta) {
		return true
	}
	if s.play.format == "ssr" && s.play.code == "preview" && s.areaLim {
		return true
	}
	return false
}

func evaluateBilibili(ctx context.Context, column string, results []biliSeedResult, zone biliZoneProbe) Result {
	toks := []string{zone.diagToken()}
	for i := range results {
		toks = append(toks, results[i].tokens()...)
	}
	attach := func(r Result) Result {
		if r.Region == "" {
			r.Region = biliCatalogLabel(column)
		}
		if r.Evidence == "" {
			r.Evidence = "B站限定番剧匿名证据不足"
		}
		r.Evidence += " [" + strings.Join(toks, " ") + "]"
		return r
	}
	uncertain := func(reason, summary string, cause error) Result {
		return attach(Result{Status: StatusError, Reason: reason, Evidence: summary, Err: &biliSummaryError{summary: summary, cause: cause}})
	}

	var bestWhole *biliSeedResult
	var bestBlock *biliSeedResult
	var bestVIP *biliSeedResult
	var vipCorroborated bool
	var sawMismatch, sawNotFound, sawNoStream, sawPaywall, sawInvalid, sawBusiness bool
	var firstErr error
	errWeight := 0
	rank := map[string]int{}
	setErr := func(err error, weight int) {
		if err == nil {
			return
		}
		if firstErr == nil || weight > errWeight {
			firstErr = err
			errWeight = weight
		}
	}

	for i := range results {
		s := &results[i]
		if s.mismatch {
			sawMismatch = true
			continue
		}
		for _, e := range []error{s.play.err, s.season.err, s.page.err} {
			if e != nil {
				if errors.Is(e, context.DeadlineExceeded) || isBiliTimeout(ctx, e) {
					setErr(e, 3)
				} else if !errors.Is(e, context.Canceled) {
					setErr(e, 2)
				}
			}
		}
		switch s.play.code {
		case "whole":
			if bestWhole == nil {
				bestWhole = s
			}
			continue
		case "area_block":
			if bestBlock == nil {
				bestBlock = s
			}
			continue
		}
		if s.page.code == "ok" && s.page.areaCopy && s.page.areaPanel != 0 && (s.metaScope || s.play.code != "not_found") {
			if bestBlock == nil {
				bestBlock = s
			}
			continue
		}
		switch s.play.code {
		case "preview":
			sawPaywall = true
			ok := biliVIPPreviewCorroborated(*s, zone, column)
			if bestVIP == nil || (ok && !vipCorroborated) {
				bestVIP, vipCorroborated = s, ok
			}
		case "paywall":
			sawPaywall = true
			if s.vipMeta || s.page.vipCopy || s.page.areaPanel == 0 {
				ok := biliVIPPreviewCorroborated(*s, zone, column)
				if bestVIP == nil || (ok && !vipCorroborated) {
					bestVIP, vipCorroborated = s, ok
				}
			}
		case "not_found":
			sawNotFound = true
		case "no_stream":
			sawNoStream = true
		case "risk_control":
			rank["challenge"] = 1
		case "rate_limited":
			rank["rate_limited"] = 1
		case "forbidden":
			rank["forbidden"] = 1
		case "foreign_redirect":
			rank["foreign"] = 1
		case "http_error":
			rank["http"] = 1
		case "neterr", "timeout":
			rank["net"] = 1
		case "invalid_json":
			sawInvalid = true
		case "business_error", "login_required":
			sawBusiness = true
		}
		for _, p := range []struct {
			code string
			err  error
		}{{s.season.code, s.season.err}, {s.page.code, s.page.err}} {
			switch p.code {
			case "challenge":
				rank["challenge"] = 1
			case "rate_limited":
				rank["rate_limited"] = 1
			case "forbidden":
				rank["forbidden"] = 1
			case "foreign_redirect":
				rank["foreign"] = 1
			case "signin_redirect":
				rank["signin"] = 1
			case "http_error", "loop":
				rank["http"] = 1
			case "neterr", "timeout":
				rank["net"] = 1
			}
		}
	}

	if bestWhole != nil {
		r := Result{
			Status:   StatusUnlocked,
			Region:   biliCatalogLabel(column),
			Reason:   "bilibili_pgc_ok",
			Evidence: "B站限定番剧匿名整集可解析（未验证登录、会员单集与 CDN 起播）",
		}
		if biliZoneFits(zone.cc, column) {
			r.Region = zone.cc
			r.RegionSource = "bilibili_pgc+zone"
		}
		return attach(r)
	}
	if bestBlock != nil {
		return attach(Result{
			Status:   StatusLocked,
			Region:   biliCatalogLabel(column),
			Reason:   "region_blocked",
			Evidence: "B站限定番剧返回明确地区限制（AREA_LIMIT / AreaLimitPanel / 地区拒绝）",
		})
	}
	if bestVIP != nil && vipCorroborated {
		r := Result{
			Status:   StatusUnlocked,
			Note:     "会员未验证",
			Region:   biliCatalogLabel(column),
			Reason:   "bilibili_vip_unverified",
			Evidence: "B站限定番剧未见地区阻断，匿名仅获会员/付费试看或需权益",
		}
		if biliZoneFits(zone.cc, column) {
			r.Region = zone.cc
			r.RegionSource = "bilibili_pgc+zone"
		}
		return attach(r)
	}

	if ctx.Err() != nil && firstErr == nil {
		firstErr = ctx.Err()
	}
	switch {
	case rank["challenge"] == 1:
		return uncertain("challenge", "B站接口触发风控校验（-352/-412/412/WAF）", firstErr)
	case rank["rate_limited"] == 1:
		return uncertain("rate_limited", "B站接口请求过于频繁（-509/-799/429）", firstErr)
	case rank["foreign"] == 1:
		return uncertain("foreign_redirect", "B站请求发生外站或非 HTTPS/非标准端口跳转", firstErr)
	case rank["signin"] == 1:
		return uncertain("signin_redirect", "B站请求跳转登录页，匿名证据不足", firstErr)
	case rank["forbidden"] == 1 && !sawNotFound:
		return uncertain("forbidden_ambiguous", "B站接口返回无地区结论的 403", firstErr)
	case firstErr != nil && (rank["net"] == 1 || errors.Is(firstErr, context.DeadlineExceeded) || isTransientNetError(firstErr)):
		reason := "request_error"
		summary := "B站探测传输失败或响应截断"
		if isBiliTimeout(ctx, firstErr) {
			reason = "timeout"
			summary = "B站探测超时"
		}
		return uncertain(reason, summary, firstErr)
	case rank["http"] == 1 && !sawNotFound:
		return uncertain("http_error", "B站接口返回异常 HTTP 状态", firstErr)
	case sawPaywall:
		return uncertain("entitlement_unverified", "B站限定样本仅见会员/付费或裸权限码，缺少地区放行印证", firstErr)
	case sawMismatch && !sawNotFound:
		return uncertain("scope_mismatch", "B站样本元数据授权范围与本列不一致", firstErr)
	case sawNotFound:
		return uncertain("catalog_unavailable", "B站限定样本下架、不可见或尚无正片，未见 AreaLimitPanel", firstErr)
	case sawNoStream:
		return uncertain("no_stream", "B站接口 code=0 但缺少整集播放流与 PLAY_WHOLE 证据", firstErr)
	case sawInvalid:
		return uncertain("invalid_response", "B站响应不是完整有效 JSON", firstErr)
	case sawBusiness:
		return uncertain("business_error", "B站接口返回无法定性的业务状态码", firstErr)
	default:
		return uncertain("insufficient_evidence", "B站限定番剧匿名证据不足", firstErr)
	}
}

func detectBilibiliHKMCTW(ctx context.Context, env *SharedEnv) Result {
	return detectBilibiliColumn(ctx, env, "hkmctw")
}

func detectBilibiliTW(ctx context.Context, env *SharedEnv) Result {
	return detectBilibiliColumn(ctx, env, "tw")
}
