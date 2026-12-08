package unlock

import (
	"compress/gzip"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type biliRoute struct {
	status    int
	body      string
	bodyFor   func(*http.Request) string
	redirect  string
	delay     time.Duration
	hijackCut bool
	gzipBody  bool
	onReq     func(*http.Request)
}

// newBiliTestEnv 按 "Host Path" 分发多域名 B站响应，并对每一次出站请求强制匿名只读红线。
func newBiliTestEnv(t *testing.T, land string, routes map[string]biliRoute) (*SharedEnv, func()) {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("B站只允许只读 GET，收到 %s %s%s", r.Method, r.Host, r.URL.Path)
		}
		q := r.URL.Query()
		if q.Has("try_look") || q.Has("access_key") || q.Has("csrf") || strings.EqualFold(q.Get("from_client"), "BROWSER") {
			t.Errorf("B站请求含禁用参数: %s %s?%s", r.Host, r.URL.Path, r.URL.RawQuery)
		}
		ck := strings.ToLower(r.Header.Get("Cookie"))
		if strings.Contains(ck, "sessdata") || strings.Contains(ck, "bili_jct") || strings.Contains(ck, "dedeuserid") {
			t.Errorf("B站请求不得携带登录 Cookie: %s %s", r.Host, r.URL.Path)
		}
		rt, ok := routes[r.Host+" "+r.URL.Path]
		if !ok {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		if rt.onReq != nil {
			rt.onReq(r)
		}
		if rt.delay > 0 {
			select {
			case <-time.After(rt.delay):
			case <-r.Context().Done():
				return
			}
		}
		if rt.redirect != "" {
			http.Redirect(w, r, rt.redirect, http.StatusFound)
			return
		}
		body := rt.body
		if rt.bodyFor != nil {
			body = rt.bodyFor(r)
		}
		if rt.hijackCut {
			hj, ok := w.(http.Hijacker)
			if !ok {
				t.Error("hijack unsupported")
				return
			}
			conn, rw, err := hj.Hijack()
			if err != nil {
				return
			}
			defer conn.Close()
			_, _ = fmt.Fprintf(rw, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body)+4096, body)
			_ = rw.Flush()
			return
		}
		st := rt.status
		if st == 0 {
			st = http.StatusOK
		}
		if strings.HasPrefix(strings.TrimSpace(body), "{") {
			w.Header().Set("Content-Type", "application/json")
		}
		if rt.gzipBody {
			w.Header().Set("Content-Encoding", "gzip")
			w.WriteHeader(st)
			gz := gzip.NewWriter(w)
			_, _ = io.WriteString(gz, body)
			_ = gz.Close()
			return
		}
		w.WriteHeader(st)
		_, _ = io.WriteString(w, body)
	}))
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, srv.Listener.Addr().String())
		},
	}
	return &SharedEnv{LandingCountry: land, BaseTransport: tr}, func() {
		tr.CloseIdleConnections()
		srv.Close()
	}
}

const (
	biliWholeBody = `{"code":0,"message":"0","result":{"accept_quality":[80,32,16],"play_check":{"play_detail":"PLAY_WHOLE"},"video_info":{"is_preview":0,"timelength":1420000,"accept_quality":[80,32,16],"dash":{"duration":1420,"video":[{"id":32,"base_url":"https://upos.example/v.m4s"}]}}}}`
	biliPrevBody  = `{"code":0,"message":"0","result":{"accept_quality":[112,80,64,32,16],"play_check":{"play_detail":"PLAY_PREVIEW"},"video_info":{"is_preview":1,"accept_quality":[112,80,64,32,16],"durl":[{"url":"https://upos.example/p.flv","length":300000,"order":1}]}}}`
	biliAreaBody  = `{"code":0,"message":"0","result":{"play_check":{"play_detail":"PLAY_NONE","limit_play_reason":"AREA_LIMIT"},"plugins":[{"name":"AreaLimitPanel","config":{"is_block":true}}],"video_info":{"accept_quality":[32]}}}`
	biliPlainPage = `<!doctype html><html><head><title>dummy</title></head><body><nav>大会员 登录</nav></body></html>`
	biliNoCCZone  = `{"code":0,"data":{"addr":"203.0.113.77","country":"","country_code":"1","ip":"203.0.113.77","isp":"SecretISP","latitude":"22.3193","longitude":"114.1694"}}`
)

func biliSeasonBody(ssid int64, title string, areaLimit int, episodes string) string {
	return fmt.Sprintf(`{"code":0,"message":"success","result":{"season_id":%d,"title":%q,"areas":[{"id":2,"name":"日本"}],"rights":{"area_limit":%d},"episodes":[%s]}}`,
		ssid, title, areaLimit, episodes)
}

func biliEpJSON(id, aid, cid int64, badge string, durMS int64) string {
	return fmt.Sprintf(`{"id":%d,"aid":%d,"bvid":"BV1xx411c7mD","cid":%d,"badge":%q,"section_type":0,"duration":%d,"pub_time":1500000000}`,
		id, aid, cid, badge, durMS)
}

func biliPageWith(title string, initState, ssr, visible string) string {
	var sb strings.Builder
	sb.WriteString(`<!doctype html><html><head><title>` + title + `</title></head><body><nav>大会员 登录</nav>`)
	if visible != "" {
		sb.WriteString(`<div class="player-mask">` + visible + `</div>`)
	}
	if initState != "" {
		sb.WriteString(`<script>window.__INITIAL_STATE__=` + initState + `;(function(){window.__INITIAL_STATE__.extra=1;})();</script>`)
	}
	if ssr != "" {
		sb.WriteString(`<script>window.playurlSSRData = ` + ssr + `;window.__playinfo__=` + ssr + `;</script>`)
	}
	sb.WriteString(`</body></html>`)
	return sb.String()
}

func biliBaseRoutes() map[string]biliRoute {
	return map[string]biliRoute{
		"api.bilibili.com /x/frontend/finger/spi": {body: `{"code":0,"data":{"b_3":"ABCDEF12-3456-7890-ABCD-EF123456789012345infoc","b_4":"buvid4-sentinel-value"}}`},
		"api.bilibili.com /x/web-interface/zone":  {body: biliNoCCZone},
	}
}

// biliFillSeeds 为某列所有种子按 ep_id / season_id 分发各自 season + 空 SSR 播放页，playurl 默认返回 playBody。
func biliFillSeeds(routes map[string]biliRoute, column, title, playBody string) map[string]biliRoute {
	seeds := biliHKMCTWSeeds
	if column == "tw" {
		seeds = biliTWSeeds
	}
	byKey := map[string]string{}
	for _, s := range seeds {
		// 每个种子给独立但有效的季、正片 ep 与当前 cid（故意不同于写死历史 cid）。
		var n int64
		_, _ = fmt.Sscanf(s.id, "%d", &n)
		ssid, ep := n, n
		aid := int64(18281381)
		if s.kind == "ss" {
			ssid = n
			ep = n + 100
		}
		key := "ep_id=" + s.id
		if s.kind == "ss" {
			key = "season_id=" + s.id
		}
		byKey[key] = biliSeasonBody(ssid, title, 1, biliEpJSON(ep, aid+n%97, 90000000+ep, "", 1420000))
		routes["www.bilibili.com /bangumi/play/"+s.kind+s.id] = biliRoute{body: biliPageWith(title, "", "", "")}
	}
	routes["api.bilibili.com /pgc/view/web/season"] = biliDynamicSeasonRoute(byKey)
	routes["api.bilibili.com /pgc/player/web/v2/playurl"] = biliRoute{body: playBody}
	return routes
}

func biliDynamicSeasonRoute(byKey map[string]string) biliRoute {
	return biliRoute{bodyFor: func(r *http.Request) string {
		q := r.URL.Query()
		if v, ok := byKey["ep_id="+q.Get("ep_id")]; ok && q.Get("ep_id") != "" {
			return v
		}
		if v, ok := byKey["season_id="+q.Get("season_id")]; ok && q.Get("season_id") != "" {
			return v
		}
		return `{"code":-404,"message":"啥都木有"}`
	}}
}

func assertNoBiliSecretLeak(t *testing.T, got Result) {
	t.Helper()
	all := got.Evidence
	if got.Err != nil {
		all += " " + got.Err.Error()
	}
	for _, bad := range []string{"203.0.113.77", "SecretISP", "22.3193", "114.1694", "ABCDEF12-3456", "buvid4-sentinel", "upos.example"} {
		if strings.Contains(all, bad) {
			t.Errorf("诊断泄露敏感或原始字段 %q: %s", bad, all)
		}
	}
}

func TestBilibiliWholeAndZoneRegion(t *testing.T) {
	for _, tc := range []struct {
		name    string
		column  string
		land    string
		title   string
		zone    string
		wantReg string
		wantSrc string
		wantCSV string
	}{
		{"hkmctw_tw_zone", "hkmctw", "JP", "DARLING in the FRANXX（僅限港澳台地區）", `{"code":0,"data":{"country":"台灣","country_code":"886","addr":"203.0.113.77","isp":"SecretISP"}}`, "TW", "bilibili_pgc+zone", "√ TW"},
		{"hkmctw_hk_numeric_zone", "hkmctw", "HK", "搖曳露營△ 第二季（僅限港澳台地區）", `{"code":0,"data":{"country":"中國香港","country_code":852}}`, "HK", "bilibili_pgc+zone", "√ HK"},
		{"hkmctw_mo_name_zone", "hkmctw", "US", "間諜教室（僅限港澳台地區）", `{"code":0,"data":{"country":"中國澳門","country_code":""}}`, "MO", "bilibili_pgc+zone", "√ MO"},
		{"hkmctw_zh_tw_not_cn", "hkmctw", "CN", "DARLING in the FRANXX（僅限港澳台地區）", `{"code":0,"data":{"country":"中國台灣","country_code":""}}`, "TW", "bilibili_pgc+zone", "√ TW"},
		{"hkmctw_shared_calling_code", "hkmctw", "US", "DARLING in the FRANXX（僅限港澳台地區）", biliNoCCZone, "HK/MO/TW", "", "√"},
		{"hkmctw_cn_zone_out_of_scope", "hkmctw", "CN", "DARLING in the FRANXX（僅限港澳台地區）", `{"code":0,"data":{"country":"中国","country_code":"86"}}`, "HK/MO/TW", "", "√"},
		{"tw_tw_zone", "tw", "TW", "進擊的巨人 第三季 Part.2（僅限台灣地區）", `{"code":0,"data":{"country":"中国台湾","country_code":"+886"}}`, "TW", "bilibili_pgc+zone", "√ TW"},
		{"tw_hk_zone_is_not_tw_visitor", "tw", "HK", "進擊的巨人 第三季 Part.2（僅限台灣地區）", `{"code":0,"data":{"country":"香港","country_code":"852"}}`, "TW", "", "√"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			routes := biliFillSeeds(biliBaseRoutes(), tc.column, tc.title, biliWholeBody)
			routes["api.bilibili.com /x/web-interface/zone"] = biliRoute{body: tc.zone}
			var sawPlay atomic.Int32
			orig := routes["api.bilibili.com /pgc/player/web/v2/playurl"]
			orig.gzipBody = true
			orig.onReq = func(r *http.Request) {
				sawPlay.Add(1)
				q := r.URL.Query()
				if q.Get("fnval") != "16" || q.Get("module") != "bangumi" || q.Get("session") == "" || q.Get("ep_id") == "" || q.Get("cid") == "" {
					t.Errorf("v2/playurl 参数异常: %s", r.URL.RawQuery)
				}
				if q.Get("cid") == "32116299" || q.Get("cid") == "120453316" {
					t.Errorf("仍在使用写死的历史 cid: %s", r.URL.RawQuery)
				}
			}
			routes["api.bilibili.com /pgc/player/web/v2/playurl"] = orig
			env, closeFn := newBiliTestEnv(t, tc.land, routes)
			defer closeFn()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			var got Result
			if tc.column == "tw" {
				got = detectBilibiliTW(ctx, env)
			} else {
				got = detectBilibiliHKMCTW(ctx, env)
			}
			if got.Status != StatusUnlocked || got.Note != "" {
				t.Fatalf("want unlocked whole, got %+v (err=%v)", got, got.Err)
			}
			if got.Region != tc.wantReg || got.RegionSource != tc.wantSrc {
				t.Errorf("region=%q src=%q, want %q / %q", got.Region, got.RegionSource, tc.wantReg, tc.wantSrc)
			}
			if cell := got.FormatCellWithRegion("√", "×", true); cell != tc.wantCSV {
				t.Errorf("csv cell=%q want %q", cell, tc.wantCSV)
			}
			if sawPlay.Load() == 0 {
				t.Error("expected at least one v2/playurl probe")
			}
			assertNoBiliSecretLeak(t, got)
		})
	}
}

func TestBilibiliAreaBlockedEvidence(t *testing.T) {
	t.Run("play_check_AREA_LIMIT", func(t *testing.T) {
		routes := biliFillSeeds(biliBaseRoutes(), "tw", "輝夜姬想讓人告白？（僅限台灣地區）", biliAreaBody)
		env, closeFn := newBiliTestEnv(t, "JP", routes)
		defer closeFn()
		got := detectBilibiliTW(context.Background(), env)
		if got.Status != StatusLocked || got.FormatCellWithRegion("√", "×", true) != "×" {
			t.Fatalf("AREA_LIMIT must be locked: %+v", got)
		}
	})

	t.Run("season_minus_404_plus_ssr_AreaLimitPanel", func(t *testing.T) {
		routes := biliBaseRoutes()
		ssr := `{"code":0,"message":"success","result":{"play_check":{"play_detail":"PLAY_NONE"},"plugins":[{"name":"AreaLimitPanel","config":{"is_block":1,"title":"地区限制"}}],"video_info":{}}}`
		initSt := `{"mediaInfo":{"season_id":21680,"title":"DARLING in the FRANXX（僅限港澳台地區）"},"epInfo":{"id":183799,"aid":18281381,"cid":34221660,"duration":1420000}}`
		for _, s := range biliHKMCTWSeeds {
			routes["www.bilibili.com /bangumi/play/"+s.kind+s.id] = biliRoute{body: biliPageWith("DARLING in the FRANXX（僅限港澳台地區）", initSt, ssr, "")}
		}
		routes["api.bilibili.com /pgc/view/web/season"] = biliRoute{body: `{"code":-404,"message":"啥都木有"}`}
		var playCalls atomic.Int32
		routes["api.bilibili.com /pgc/player/web/v2/playurl"] = biliRoute{body: biliWholeBody, onReq: func(*http.Request) { playCalls.Add(1) }}
		env, closeFn := newBiliTestEnv(t, "SG", routes)
		defer closeFn()
		got := detectBilibiliHKMCTW(context.Background(), env)
		if got.Status != StatusLocked {
			t.Fatalf("AreaLimitPanel(is_block=1) with -404 season must be locked: %+v", got)
		}
		if playCalls.Load() != 0 {
			t.Errorf("SSR 已确证同集锁区，不应重复请求 playurl，got %d", playCalls.Load())
		}
		if !strings.Contains(got.Evidence, "ssr") || !strings.Contains(got.Evidence, "a1") {
			t.Errorf("evidence should record SSR + areaPanel=1: %s", got.Evidence)
		}
	})

	t.Run("minus_10403_with_region_copy", func(t *testing.T) {
		routes := biliFillSeeds(biliBaseRoutes(), "hkmctw", "DARLING in the FRANXX（僅限港澳台地區）",
			`{"code":-10403,"message":"抱歉您所在地区不可观看！"}`)
		var legacyCalls atomic.Int32
		routes["api.bilibili.com /pgc/player/web/playurl"] = biliRoute{body: biliWholeBody, onReq: func(*http.Request) { legacyCalls.Add(1) }}
		env, closeFn := newBiliTestEnv(t, "US", routes)
		defer closeFn()
		got := detectBilibiliHKMCTW(context.Background(), env)
		if got.Status != StatusLocked {
			t.Fatalf("-10403 with explicit region copy must be locked: %+v", got)
		}
		if legacyCalls.Load() != 0 {
			t.Error("-10403 must not fall back to legacy playurl")
		}
	})

	t.Run("visible_region_copy_with_matching_title", func(t *testing.T) {
		routes := biliFillSeeds(biliBaseRoutes(), "tw", "進擊的巨人 第三季 Part.2（僅限台灣地區）", `{"code":-404,"message":"啥都木有"}`)
		routes["api.bilibili.com /pgc/view/web/season"] = biliRoute{body: `{"code":-404,"message":"啥都木有"}`}
		for _, s := range biliTWSeeds {
			routes["www.bilibili.com /bangumi/play/"+s.kind+s.id] = biliRoute{
				body: biliPageWith("進擊的巨人 第三季 Part.2（僅限台灣地區）", "", "", `<script>"抱歉您所在地区不可观看！"</script>非常抱歉，根據版權方要求，您所在地區無法觀看本片`),
			}
		}
		env, closeFn := newBiliTestEnv(t, "MY", routes)
		defer closeFn()
		got := detectBilibiliTW(context.Background(), env)
		if got.Status != StatusLocked {
			t.Fatalf("visible region-denied copy with matching title should lock: %+v", got)
		}
	})
}

func TestBilibiliNotLockedOnAmbiguousBusinessOrRisk(t *testing.T) {
	for _, tc := range []struct {
		name       string
		httpStatus int
		playBody   string
		seasonBody string
		pageRoute  biliRoute
		wantReason string
	}{
		{"bare_minus_10403", 200, `{"code":-10403,"message":"抱歉，您无权观看"}`, "", biliRoute{}, "business_error"},
		{"empty_minus_10403", 200, `{"code":-10403,"message":""}`, "", biliRoute{}, "business_error"},
		{"code_10004001_bare", 200, `{"code":10004001,"message":"error"}`, "", biliRoute{}, "business_error"},
		{"minus_403_permission", 200, `{"code":-403,"message":"访问权限不足"}`, "", biliRoute{}, "entitlement_unverified"},
		{"all_minus_404_no_panel", 200, `{"code":-404,"message":"啥都木有"}`, `{"code":-404,"message":"啥都木有"}`, biliRoute{}, "catalog_unavailable"},
		{"biz_minus_352", 200, `{"code":-352,"message":"风控校验失败"}`, "", biliRoute{}, "challenge"},
		{"biz_minus_412", 200, `{"code":-412,"message":"请求被拦截"}`, "", biliRoute{}, "challenge"},
		{"http_412", http.StatusPreconditionFailed, `precondition failed`, "", biliRoute{}, "challenge"},
		{"waf_html", 200, `<html>Just a moment... cf_chl_token</html>`, "", biliRoute{}, "challenge"},
		{"biz_minus_509", 200, `{"code":-509,"message":"请求过于频繁"}`, "", biliRoute{}, "rate_limited"},
		{"biz_minus_799", 200, `{"code":-799,"message":"请求过于频繁"}`, "", biliRoute{}, "rate_limited"},
		{"http_429", http.StatusTooManyRequests, `too many requests`, "", biliRoute{}, "rate_limited"},
		{"http_403_plain", http.StatusForbidden, `Forbidden`, "", biliRoute{}, "forbidden_ambiguous"},
		{"code0_accept_quality_only", 200, `{"code":0,"result":{"accept_quality":[112,80,32],"video_info":{"accept_quality":[112,80,32],"support_formats":[{"quality":112}]}}}`, "", biliRoute{}, "no_stream"},
		{"code0_missing_is_preview_no_whole", 200, `{"code":0,"result":{"video_info":{"dash":{"duration":1420,"video":[{"id":32,"base_url":"https://upos.example/v.m4s"}]}}}}`, "", biliRoute{}, "no_stream"},
		{"drm_unsupported_is_not_area_lock", 200, `{"code":0,"result":{"play_check":{"play_detail":"PLAY_NONE","limit_play_reason":"DRM_UNSUPPORTED"},"video_info":{}}}`, "", biliRoute{}, "no_stream"},
		{"paid_fragment_missing_is_preview", 200, `{"code":0,"result":{"video_info":{"timelength":300000,"durl":[{"url":"https://upos.example/frag.flv","length":300000}]}}}`, "", biliRoute{}, "no_stream"},
		{"paid_short_fragment_explicit_not_preview", 200, `{"code":0,"result":{"video_info":{"is_preview":0,"timelength":300000,"durl":[{"url":"https://upos.example/frag.flv","length":300000}]}}}`, "", biliRoute{}, "entitlement_unverified"},
		{"foreign_redirect", 200, `{"code":-404}`, "", biliRoute{redirect: "https://evil.example/landing"}, "foreign_redirect"},
		{"signin_redirect", 200, `{"code":-404}`, "", biliRoute{redirect: "https://passport.bilibili.com/login"}, "signin_redirect"},
		{"http_downgrade_redirect", 200, `{"code":-404}`, "", biliRoute{redirect: "http://www.bilibili.com/bangumi/play/ep183799"}, "foreign_redirect"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			routes := biliFillSeeds(biliBaseRoutes(), "hkmctw", "DARLING in the FRANXX（僅限港澳台地區）", tc.playBody)
			pl := routes["api.bilibili.com /pgc/player/web/v2/playurl"]
			pl.status = tc.httpStatus
			routes["api.bilibili.com /pgc/player/web/v2/playurl"] = pl
			if tc.seasonBody != "" {
				routes["api.bilibili.com /pgc/view/web/season"] = biliRoute{body: tc.seasonBody}
			}
			if tc.pageRoute.redirect != "" || tc.pageRoute.body != "" {
				for _, s := range biliHKMCTWSeeds {
					routes["www.bilibili.com /bangumi/play/"+s.kind+s.id] = tc.pageRoute
				}
			}
			env, closeFn := newBiliTestEnv(t, "US", routes)
			defer closeFn()
			got := detectBilibiliHKMCTW(context.Background(), env)
			if got.Status != StatusError {
				t.Fatalf("want StatusError(-), got %+v", got)
			}
			if got.Reason != tc.wantReason {
				t.Fatalf("reason=%q want %q: %+v (err=%v)", got.Reason, tc.wantReason, got, got.Err)
			}
			wantNorm := map[string]string{
				"challenge": "challenge", "rate_limited": "challenge", "forbidden_ambiguous": "challenge",
				"foreign_redirect": "request_error", "http_error": "request_error",
			}[tc.wantReason]
			if wantNorm == "" {
				wantNorm = "insufficient_evidence"
			}
			if norm := normalizeUncertainReason(got); norm != wantNorm {
				t.Errorf("normalizeUncertainReason(%s)=%q want %q", tc.wantReason, norm, wantNorm)
			}
			assertNoBiliSecretLeak(t, got)
		})
	}
}

func TestBilibiliTruncatedBodyPreservesCause(t *testing.T) {
	routes := biliFillSeeds(biliBaseRoutes(), "tw", "進擊的巨人 第三季 Part.2（僅限台灣地區）", biliWholeBody)
	pl := routes["api.bilibili.com /pgc/player/web/v2/playurl"]
	pl.hijackCut = true
	routes["api.bilibili.com /pgc/player/web/v2/playurl"] = pl
	env, closeFn := newBiliTestEnv(t, "TW", routes)
	defer closeFn()
	got := detectBilibiliTW(context.Background(), env)
	if got.Status != StatusError {
		t.Fatalf("truncated playurl must not unlock: %+v", got)
	}
	if got.Err == nil || (!errors.Is(got.Err, io.ErrUnexpectedEOF) && got.Reason == "request_error") {
		t.Errorf("truncation cause lost: reason=%q err=%v", got.Reason, got.Err)
	}
	if got.Reason == "request_error" && !errors.Is(got.Err, io.ErrUnexpectedEOF) {
		t.Errorf("request_error should unwrap io.ErrUnexpectedEOF: %v", got.Err)
	}
}

func TestBilibiliVIPPreviewCorroboration(t *testing.T) {
	for _, tc := range []struct {
		name      string
		column    string
		zone      string
		panel     bool
		areaLimit int
		vipBadge  bool
		wantOK    bool
		wantCSV   string
	}{
		{"hkmctw_panel_unblocked_meta", "hkmctw", biliNoCCZone, true, 1, true, true, "√(会员未验证)"},
		{"hkmctw_zone_tw", "hkmctw", `{"code":0,"data":{"country":"台灣","country_code":"886"}}`, false, 1, true, true, "√(会员未验证) TW"},
		{"hkmctw_area_limit_and_vip_badge", "hkmctw", biliNoCCZone, false, 1, true, true, "√(会员未验证)"},
		{"tw_zone_hk_not_corroborated", "tw", `{"code":0,"data":{"country":"香港","country_code":"852"}}`, false, 0, false, false, "-"},
		{"tw_zone_tw", "tw", `{"code":0,"data":{"country":"台灣","country_code":"886"}}`, false, 0, false, true, "√(会员未验证) TW"},
		{"hkmctw_zone_de_blocks_anon_preview_guess", "hkmctw", `{"code":0,"data":{"country":"德国","country_code":"49"}}`, false, 1, true, false, "-"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			routes := biliBaseRoutes()
			routes["api.bilibili.com /x/web-interface/zone"] = biliRoute{body: tc.zone}
			seeds := biliHKMCTWSeeds
			ssid, epID, title := int64(21680), int64(183799), "DARLING in the FRANXX（僅限港澳台地區）"
			if tc.column == "tw" {
				seeds = biliTWSeeds
				ssid, epID, title = 26963, 268176, "進擊的巨人 第三季 Part.2（僅限台灣地區）"
			}
			badge := ""
			if tc.vipBadge {
				badge = "会员"
			}
			routes["api.bilibili.com /pgc/view/web/season"] = biliRoute{body: biliSeasonBody(ssid, title, tc.areaLimit, biliEpJSON(epID, 18281381, 34221660, badge, 1420000))}
			routes["api.bilibili.com /pgc/player/web/v2/playurl"] = biliRoute{body: biliPrevBody}
			for _, s := range seeds {
				vis := ""
				if tc.vipBadge {
					vis = "试看 6 分钟，开通大会员观看完整版"
				}
				routes["www.bilibili.com /bangumi/play/"+s.kind+s.id] = biliRoute{body: biliPageWith(title, "", "", vis)}
			}
			if tc.panel {
				ssr := `{"code":0,"result":{"play_check":{"play_detail":"PLAY_PREVIEW"},"plugins":[{"name":"AreaLimitPanel","config":{"is_block":false}}],"video_info":{"is_preview":1,"durl":[{"url":"https://upos.example/p.flv","length":300000}]}}}`
				initSt := fmt.Sprintf(`{"mediaInfo":{"season_id":%d,"title":%q},"epInfo":{"id":%d,"aid":18281381,"cid":34221660,"badge":"会员","duration":1420000}}`, ssid, title, epID)
				for _, s := range seeds {
					routes["www.bilibili.com /bangumi/play/"+s.kind+s.id] = biliRoute{body: biliPageWith(title, initSt, ssr, "开通大会员")}
				}
			}
			env, closeFn := newBiliTestEnv(t, "JP", routes)
			defer closeFn()
			var got Result
			if tc.column == "tw" {
				got = detectBilibiliTW(context.Background(), env)
			} else {
				got = detectBilibiliHKMCTW(context.Background(), env)
			}
			if tc.wantOK {
				if got.Status != StatusUnlocked || got.Note != "会员未验证" || got.Reason != "bilibili_vip_unverified" {
					t.Fatalf("want √(会员未验证), got %+v", got)
				}
			} else if got.Status != StatusError || got.Reason != "entitlement_unverified" {
				t.Fatalf("want -(entitlement_unverified), got %+v", got)
			}
			if cell := got.FormatCellWithRegion("√", "×", true); cell != tc.wantCSV {
				t.Errorf("csv=%q want %q", cell, tc.wantCSV)
			}
			assertNoBiliSecretLeak(t, got)
		})
	}
}

func TestBilibiliDynamicEpisodeSelectionAndFallbacks(t *testing.T) {
	t.Run("switches_from_vip_pinned_to_free_sibling_with_fresh_cid", func(t *testing.T) {
		routes := biliBaseRoutes()
		now := time.Now().Unix()
		eps := strings.Join([]string{
			biliEpJSON(183799, 18281381, 29892777, "会员", 1420000),
			biliEpJSON(183800, 18281382, 55500001, "", 1420000),
			`{"id":183801,"aid":1,"cid":1,"badge":"预告","section_type":0,"duration":90000}`,
			`{"id":183802,"aid":1,"cid":2,"badge":"","section_type":1,"duration":1420000}`,
			fmt.Sprintf(`{"id":183803,"aid":1,"cid":3,"badge":"","section_type":0,"duration":1420000,"pub_time":%d}`, now+86400*30),
		}, ",")
		season := fmt.Sprintf(`{"code":0,"result":{"season_id":21680,"title":"DARLING in the FRANXX（僅限港澳台地區）","areas":[{"id":2,"name":"日本"}],"rights":{"area_limit":1},"episodes":[%s],"section":[{"type":5,"episodes":[%s]}]}}`,
			eps, biliEpJSON(183900, 9, 99999999, "", 1420000))
		routes["api.bilibili.com /pgc/view/web/season"] = biliRoute{body: season}
		routes["www.bilibili.com /bangumi/play/ep183799"] = biliRoute{body: biliPageWith("DARLING in the FRANXX（僅限港澳台地區）",
			`{"mediaInfo":{"season_id":21680,"title":"DARLING in the FRANXX（僅限港澳台地區）"},"epInfo":{"id":183799,"aid":18281381,"cid":29892777,"badge":"会员","duration":1420000}}`,
			biliPrevBody, "开通大会员")}
		var mu sync.Mutex
		var epCIDs []string
		routes["api.bilibili.com /pgc/player/web/v2/playurl"] = biliRoute{onReq: func(r *http.Request) {
			q := r.URL.Query()
			mu.Lock()
			epCIDs = append(epCIDs, q.Get("ep_id")+"/"+q.Get("cid"))
			mu.Unlock()
			if q.Get("ep_id") != "183800" || q.Get("cid") != "55500001" || q.Get("avid") != "18281382" {
				t.Errorf("应选择同季免费正片 183800/55500001: %s", r.URL.RawQuery)
			}
		}, body: biliWholeBody}
		env, closeFn := newBiliTestEnv(t, "TW", routes)
		defer closeFn()
		got := detectBilibiliHKMCTW(context.Background(), env)
		if got.Status != StatusUnlocked || got.Note != "" {
			t.Fatalf("free sibling whole should be plain unlocked: %+v", got)
		}
		if !strings.Contains(got.Evidence, "fv2s") {
			t.Errorf("evidence should mark sibling play probe as v2s: %s", got.Evidence)
		}
		mu.Lock()
		defer mu.Unlock()
		if len(epCIDs) == 0 {
			t.Fatal("no playurl request recorded")
		}
	})

	t.Run("stale_cid_minus_400_retries_without_cid", func(t *testing.T) {
		routes := biliFillSeeds(biliBaseRoutes(), "hkmctw", "DARLING in the FRANXX（僅限港澳台地區）", `{"code":-400,"message":"请求错误"}`)
		var withCID, noCID atomic.Int32
		routes["api.bilibili.com /pgc/player/web/v2/playurl"] = biliRoute{onReq: func(r *http.Request) {
			if r.URL.Query().Has("cid") {
				withCID.Add(1)
			} else {
				noCID.Add(1)
			}
		}, body: `{"code":-400,"message":"请求错误"}`}
		env, closeFn := newBiliTestEnv(t, "HK", routes)
		defer closeFn()
		got := detectBilibiliHKMCTW(context.Background(), env)
		if got.Status != StatusError || got.Reason != "business_error" {
			t.Fatalf("want business_error after retry, got %+v", got)
		}
		if withCID.Load() == 0 || noCID.Load() == 0 {
			t.Errorf("expected retry without cid: withCID=%d noCID=%d", withCID.Load(), noCID.Load())
		}
	})

	t.Run("v2_http_404_falls_back_to_legacy_v1", func(t *testing.T) {
		routes := biliFillSeeds(biliBaseRoutes(), "hkmctw", "DARLING in the FRANXX（僅限港澳台地區）", biliWholeBody)
		routes["api.bilibili.com /pgc/player/web/v2/playurl"] = biliRoute{status: http.StatusNotFound, body: `404 page not found`}
		var v1Calls atomic.Int32
		routes["api.bilibili.com /pgc/player/web/playurl"] = biliRoute{body: biliWholeBody, onReq: func(*http.Request) { v1Calls.Add(1) }}
		env, closeFn := newBiliTestEnv(t, "TW", routes)
		defer closeFn()
		got := detectBilibiliHKMCTW(context.Background(), env)
		if got.Status != StatusUnlocked || v1Calls.Load() == 0 {
			t.Fatalf("HTTP 404 on v2 should try v1: calls=%d got=%+v", v1Calls.Load(), got)
		}
		if !strings.Contains(got.Evidence, "fv1") {
			t.Errorf("evidence should record v1 format: %s", got.Evidence)
		}
	})
}

func TestBilibiliThirdWaveAndScopeMismatch(t *testing.T) {
	t.Run("third_seed_recovers_when_first_two_not_found", func(t *testing.T) {
		routes := biliBaseRoutes()
		routes["api.bilibili.com /pgc/view/web/season"] = biliRoute{body: `{"code":-404,"message":"啥都木有"}`}
		routes["api.bilibili.com /pgc/player/web/v2/playurl"] = biliRoute{body: `{"code":-404,"message":"啥都木有"}`}
		var third atomic.Int32
		routes["www.bilibili.com /bangumi/play/ep183799"] = biliRoute{body: biliPlainPage}
		routes["www.bilibili.com /bangumi/play/ss37804"] = biliRoute{body: biliPlainPage}
		routes["www.bilibili.com /bangumi/play/ep717525"] = biliRoute{
			onReq: func(*http.Request) { third.Add(1) },
			body: biliPageWith("間諜教室（僅限港澳台地區）",
				`{"mediaInfo":{"season_id":44485,"title":"間諜教室（僅限港澳台地區）"},"epInfo":{"id":717525,"aid":900,"cid":777001,"duration":1420000}}`,
				biliWholeBody, ""),
		}
		env, closeFn := newBiliTestEnv(t, "TW", routes)
		defer closeFn()
		got := detectBilibiliHKMCTW(context.Background(), env)
		if got.Status != StatusUnlocked || third.Load() == 0 {
			t.Fatalf("third wave should recover: third=%d got=%+v", third.Load(), got)
		}
		if !strings.Contains(got.Evidence, "ssn3:") {
			t.Errorf("evidence should include seed 3: %s", got.Evidence)
		}
	})

	t.Run("risk_control_stops_third_wave", func(t *testing.T) {
		routes := biliBaseRoutes()
		routes["api.bilibili.com /pgc/view/web/season"] = biliRoute{body: `{"code":-352,"message":"风控"}`}
		routes["api.bilibili.com /pgc/player/web/v2/playurl"] = biliRoute{body: `{"code":-352,"message":"风控"}`}
		var third atomic.Int32
		routes["www.bilibili.com /bangumi/play/ep183799"] = biliRoute{body: biliPlainPage}
		routes["www.bilibili.com /bangumi/play/ss37804"] = biliRoute{body: biliPlainPage}
		routes["www.bilibili.com /bangumi/play/ep717525"] = biliRoute{body: biliPlainPage, onReq: func(*http.Request) { third.Add(1) }}
		env, closeFn := newBiliTestEnv(t, "US", routes)
		defer closeFn()
		got := detectBilibiliHKMCTW(context.Background(), env)
		if got.Status != StatusError || got.Reason != "challenge" || third.Load() != 0 {
			t.Fatalf("challenge must not fan out third wave: third=%d got=%+v", third.Load(), got)
		}
	})

	t.Run("hkmo_only_title_mismatches_hkmctw", func(t *testing.T) {
		routes := biliFillSeeds(biliBaseRoutes(), "hkmctw", "某剧场版（僅限港澳地區）", `{"code":-10403,"message":"抱歉您所在地区不可观看！"}`)
		env, closeFn := newBiliTestEnv(t, "US", routes)
		defer closeFn()
		got := detectBilibiliHKMCTW(context.Background(), env)
		if got.Status != StatusError || got.Reason != "scope_mismatch" {
			t.Fatalf("HK/MO-only title must not judge TW-including column: %+v", got)
		}
		if norm := normalizeUncertainReason(got); norm != "insufficient_evidence" {
			t.Errorf("scope_mismatch normalized to %q", norm)
		}
	})
}

func TestBilibiliNextDataPageAndRedirectGuards(t *testing.T) {
	nextHTML := `<!doctype html><html><head><title>間諜教室（僅限港澳台地區）_番剧</title></head><body>` +
		`<div data-id="__NEXT_DATA__">not a script</div>` +
		`<script id="__NEXT_DATA__" type="application/json">{"props":{"pageProps":{"dehydratedState":{"queries":[` +
		`{"queryKey":["other/query",{}],"state":{"data":{"season_id":1,"title":"僅限大陸"}}},` +
		`{"queryKey":["pgc/view/web/simple/season",{"season_id":44485}],"state":{"data":{"season_id":44485,"title":"間諜教室（僅限港澳台地區）","episodes":[{"ep_id":717525,"aid":900,"cid":777001,"duration":1420000}]}}}` +
		`]}}}}</script>` +
		`<script>window.playurlSSRData={"code":0,"result":{"play_check":{"play_detail":"PLAY_WHOLE"},"video_info":{"is_preview":0,"timelength":300000,"durl":[{"url":"https://upos.example/short.flv"}]}}};(function(){})();</script>` +
		`</body></html>`
	u, _ := url.Parse("https://www.bilibili.com/bangumi/play/ep717525")
	p := parseBiliPage([]byte(nextHTML), u, biliHTTPResult{hops: 1, bucket: "lt64k"})
	if p.scope != "hkmctw" || p.seasonID != 44485 || p.ssrSource != "ssr_next" {
		t.Fatalf("Next + SSR parse mismatch: %+v", p)
	}
	if p.ep.DurationMS != 1420000 {
		t.Errorf("Next episodes should supply duration 1420000, got %d", p.ep.DurationMS)
	}
	// PLAY_WHOLE 为强整集信号；缺 PLAY_WHOLE 的同款 300s 残片则必须被 Next 时长拦截为 preview。
	fragHTML := strings.Replace(nextHTML, `"play_detail":"PLAY_WHOLE"`, `"play_detail":""`, 1)
	p2 := parseBiliPage([]byte(fragHTML), u, biliHTTPResult{bucket: "lt64k"})
	if p2.ssr.code != "preview" {
		t.Errorf("short fragment without PLAY_WHOLE must be preview via Next duration: %+v", p2.ssr)
	}
	if p.vipCopy {
		t.Error("nav-only 大会员/登录 must not set vipCopy")
	}

	t.Run("same_site_redirect_followed_and_loop_bounded", func(t *testing.T) {
		routes := biliFillSeeds(biliBaseRoutes(), "hkmctw", "DARLING in the FRANXX（僅限港澳台地區）", biliWholeBody)
		routes["www.bilibili.com /bangumi/play/ep183799"] = biliRoute{redirect: "https://www.bilibili.com/bangumi/play/ss21680"}
		routes["www.bilibili.com /bangumi/play/ss21680"] = biliRoute{body: biliPageWith("DARLING in the FRANXX（僅限港澳台地區）", "", "", "")}
		env, closeFn := newBiliTestEnv(t, "TW", routes)
		defer closeFn()
		got := detectBilibiliHKMCTW(context.Background(), env)
		if got.Status != StatusUnlocked || !strings.Contains(got.Evidence, "pg1:ok.h1") {
			t.Fatalf("same-site redirect should be followed once: %+v", got)
		}

		cli := newBiliNoRedirectClient(env.BaseTransport)
		routes["www.bilibili.com /bangumi/play/ep183799"] = biliRoute{redirect: "https://www.bilibili.com/bangumi/play/ep183799"}
		res := biliGet(context.Background(), cli, "https://www.bilibili.com/bangumi/play/ep183799", biliPageHeaders(""), maxBiliPageBody, true)
		if res.code != "loop" || res.hops > maxBiliHops+1 {
			t.Errorf("redirect loop not bounded: code=%q hops=%d", res.code, res.hops)
		}
	})
}

func TestBilibiliZoneSingleflightAndCache(t *testing.T) {
	routes := biliBaseRoutes()
	var zoneCalls atomic.Int32
	routes["api.bilibili.com /x/web-interface/zone"] = biliRoute{
		delay: 80 * time.Millisecond,
		body:  `{"code":0,"data":{"country":"台灣","country_code":"886","addr":"203.0.113.77"}}`,
		onReq: func(*http.Request) { zoneCalls.Add(1) },
	}
	// 两列都给整集响应，使两侧都进入 zone 宽限窗口并共享同一次单飞结果。
	for col, title := range map[string]string{"hkmctw": "DARLING in the FRANXX（僅限港澳台地區）", "tw": "進擊的巨人 第三季 Part.2（僅限台灣地區）"} {
		biliFillSeeds(routes, col, title, biliWholeBody)
	}
	env, closeFn := newBiliTestEnv(t, "TW", routes)
	defer closeFn()
	var wg sync.WaitGroup
	res := make([]Result, 4)
	for i := range res {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			if i%2 == 0 {
				res[i] = detectBilibiliHKMCTW(context.Background(), env)
			} else {
				res[i] = detectBilibiliTW(context.Background(), env)
			}
		}(i)
	}
	wg.Wait()
	if zoneCalls.Load() != 1 {
		t.Errorf("zone singleflight+cache should call once, got %d", zoneCalls.Load())
	}
	for i, r := range res {
		if r.Status != StatusUnlocked || r.Region != "TW" || r.RegionSource != "bilibili_pgc+zone" {
			t.Errorf("res[%d]=%+v", i, r)
		}
		if r.PageRegion != "" {
			t.Errorf("PageRegion must not mix zone into page_region: %+v", r)
		}
	}

	// 失败（如 -352）不得缓存，下次调用应重试。
	var failCalls atomic.Int32
	routes2 := biliBaseRoutes()
	routes2["api.bilibili.com /x/web-interface/zone"] = biliRoute{body: `{"code":-352}`, onReq: func(*http.Request) { failCalls.Add(1) }}
	env2, close2 := newBiliTestEnv(t, "US", routes2)
	defer close2()
	p1 := env2.getBilibiliZone(context.Background())
	p2 := env2.getBilibiliZone(context.Background())
	if p1.code != "challenge" || p2.code != "challenge" || failCalls.Load() != 2 {
		t.Errorf("failed zone probe must not be cached: p1=%+v p2=%+v calls=%d", p1, p2, failCalls.Load())
	}
}

func TestBilibiliParsersAndReasonNormalization(t *testing.T) {
	for _, tc := range []struct{ title, want string }{
		{"DARLING in the FRANXX（僅限港澳台地區）", "hkmctw"},
		{"搖曳露營△ 第二季（僅限港、澳、台）", "hkmctw"},
		{"進擊的巨人 第三季 Part.2（僅限台灣地區）", "tw"},
		{"輝夜姬想讓人告白？（台灣限定）", "tw"},
		{"劇場版（僅限港澳地區）", "hkmo"},
		{"某片（僅限中國大陸）", "cn"},
		{"普通新番 日本", "none"},
	} {
		if got := biliTitleScope(tc.title); got != tc.want {
			t.Errorf("biliTitleScope(%q)=%q want %q", tc.title, got, tc.want)
		}
	}
	for _, tc := range []struct {
		country string
		want    string
	}{
		{"中國台灣", "TW"}, {"中国台湾", "TW"}, {"台灣", "TW"},
		{"中國香港", "HK"}, {"香港", "HK"},
		{"中國澳門", "MO"}, {"澳門", "MO"},
		{"中国", "CN"}, {"中國大陸", "CN"},
		{"中国台湾省周边", ""},
	} {
		if got := biliZoneCountryName(tc.country); got != tc.want {
			t.Errorf("biliZoneCountryName(%q)=%q want %q", tc.country, got, tc.want)
		}
	}
	for _, reason := range []string{
		"challenge", "rate_limited", "foreign_redirect", "signin_redirect", "forbidden_ambiguous",
		"timeout", "request_error", "http_error", "entitlement_unverified", "scope_mismatch",
		"catalog_unavailable", "no_stream", "invalid_response", "business_error", "insufficient_evidence",
	} {
		r := Result{Status: StatusError, Reason: reason, Err: &biliSummaryError{summary: "B站接口返回无法定性的业务状态码", cause: errors.New("inner")}}
		if got := normalizeUncertainReason(r); got == "" {
			t.Errorf("reason %q not normalized", reason)
		}
	}
	frag := []byte(`{"code":0,"result":{"video_info":{"is_preview":0,"timelength":300000,"durl":[{"url":"https://upos.example/frag.flv","length":300000}]}}}`)
	if p := parseBiliPlayJSON(frag, "v2", biliEpisode{ID: 717525}, false); p.code != "preview" {
		t.Errorf("unknown ep duration + 5min durl without PLAY_WHOLE: got %q want preview", p.code)
	}
	fullShort := []byte(`{"code":0,"result":{"play_check":{"play_detail":"PLAY_WHOLE"},"video_info":{"is_preview":0,"timelength":300000,"durl":[{"url":"https://upos.example/full.flv","length":300000}]}}}`)
	if p := parseBiliPlayJSON(fullShort, "v2", biliEpisode{ID: 717525}, false); p.code != "whole" {
		t.Errorf("explicit PLAY_WHOLE short episode should stay whole: got %q", p.code)
	}

	cause := context.DeadlineExceeded
	wrapped := &biliSummaryError{summary: "B站探测超时", cause: cause}
	if !errors.Is(wrapped, context.DeadlineExceeded) {
		t.Error("biliSummaryError must unwrap cause")
	}
	if got := normalizeUncertainReason(Result{Status: StatusError, Reason: "timeout", Err: wrapped}); got != "timeout" {
		t.Errorf("timeout normalized to %q", got)
	}
}
