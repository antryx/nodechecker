package unlock

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestFirstStageResultOutcomes(t *testing.T) {
	for _, tc := range []struct {
		result  Result
		outcome string
		cell    string
	}{
		{Result{}, "unknown", "-"},
		{Result{Status: StatusError, Err: fmt.Errorf("HTTP 429")}, "unknown", "-"},
		{Result{Status: StatusError, Err: fmt.Errorf("wrapped: %w", context.DeadlineExceeded)}, "network_error", "-"},
		{Result{Status: StatusSkipped, Err: context.Canceled}, "skipped", "-"},
		{Result{Status: StatusLocked}, "restricted", "×"},
		{Result{Status: StatusUnlocked}, "unlocked", "√"},
		{Result{RawValue: "原生 IP"}, "observed", "原生 IP"},
		{Result{RawValue: "未知"}, "unknown", "未知"},
	} {
		if got := tc.result.Outcome(); got != tc.outcome {
			t.Errorf("%+v outcome=%s want %s", tc.result, got, tc.outcome)
		}
		if got := tc.result.FormatCell("√", "×"); got != tc.cell {
			t.Errorf("%+v cell=%s want %s", tc.result, got, tc.cell)
		}
	}
}

func TestFirstStageRegionalAmbiguousHTTPAndChallenge(t *testing.T) {
	ids := []string{"bilibili_hkmctw", "bilibili_tw", "bahamut"}
	for _, tc := range []struct {
		name string
		code int
		body string
	}{{"forbidden", 403, "Forbidden"}, {"rate limit", 429, "rate limited"}, {"server error", 503, "error"}, {"challenge", 200, "Just a moment... cf_chl_token"}} {
		t.Run(tc.name, func(t *testing.T) {
			env, close := localEnv(t, tc.code, tc.body)
			defer close()
			for _, id := range ids {
				def, ok := GetPlatform(id)
				if !ok {
					t.Fatalf("unknown platform %s", id)
				}
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				got := def.Detect(ctx, env)
				cancel()
				if got.Status != StatusError {
					t.Errorf("%s: %+v", id, got)
				}
			}
		})
	}
}

func TestFirstStageStructuredRegionalEvidence(t *testing.T) {
	for _, tc := range []struct {
		id   string
		body string
		want Status
	}{
		{"bilibili_hkmctw", `{}`, StatusError},
		{"bilibili_hkmctw", `{"code":0}`, StatusError},
		{"bilibili_hkmctw", `{"code":0,"result":{"play_check":{"play_detail":"PLAY_PREVIEW"},"video_info":{"is_preview":1,"accept_quality":[112,80,64,32,16],"durl":[{"url":"https://upos.example/p.flv","length":300000}]}}}`, StatusError},
		{"bilibili_hkmctw", `{"code":-10403}`, StatusError},
		{"bilibili_hkmctw", `{"code":-10403,"message":"抱歉您所在地区不可观看！"}`, StatusLocked},
		{"bilibili_tw", `{"code":-10403,"message":"抱歉您所在地区不可观看！"}`, StatusLocked},
		{"bilibili_hkmctw", `{"code":0,"result":{"play_check":{"play_detail":"PLAY_WHOLE"},"video_info":{"is_preview":0,"timelength":1420000,"dash":{"duration":1420,"video":[{"id":32,"base_url":"https://upos.example/v.m4s"}]}}}}`, StatusUnlocked},
		{"bilibili_tw", `{"code":0,"result":{"play_check":{"play_detail":"PLAY_WHOLE"},"video_info":{"is_preview":0,"timelength":1420000,"dash":{"duration":1420,"video":[{"id":32,"base_url":"https://upos.example/v.m4s"}]}}}}`, StatusUnlocked},
		{"bilibili_hkmctw", `{"code":-400}`, StatusError},
		{"bilibili_hkmctw", `{"code":-412}`, StatusError},
	} {
		env, close := localEnv(t, 200, tc.body)
		def, _ := GetPlatform(tc.id)
		got := def.Detect(context.Background(), env)
		close()
		if got.Status != tc.want {
			t.Errorf("%s %s: %+v", tc.id, tc.body, got)
		}
	}
}

func TestFirstStageChatGPTMobileStatusEvidence(t *testing.T) {
	for _, tc := range []struct {
		body string
		want bool
	}{
		{`{"status":"ok"}`, true},
		{`{"status":"normal"}`, true},
		{`{"ok":true}`, true},
		{`{"ok":false}`, false},
		{`{"status":"error"}`, false},
		{`{}`, false},
		{`<html>200</html>`, false},
	} {
		got := chatGPTMobileEvidence(http.StatusOK, []byte(tc.body))
		if (got == nil) != tc.want {
			t.Errorf("body %s: %+v", tc.body, got)
		}
	}
}

func TestFirstStageChatGPTWebCookieResponseUsesServiceRegion(t *testing.T) {
	for _, tc := range []struct {
		body string
		want Status
	}{
		{`{"cookie_consent_required":false}`, StatusUnlocked},
		{`{"cookie_consent_required":true}`, StatusUnlocked},
		{`{}`, StatusError},
	} {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.Contains(r.URL.Path, "cdn-cgi/trace") {
				io.WriteString(w, "loc=JP\n")
			} else {
				io.WriteString(w, tc.body)
			}
		}))
		tr := srv.Client().Transport.(*http.Transport).Clone()
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
		tr.DialContext = redirectToLocalServer(srv)
		got := detectChatGPTWeb(context.Background(), &SharedEnv{BaseTransport: tr})
		tr.CloseIdleConnections()
		srv.Close()
		if got.Status != tc.want {
			t.Errorf("%s: %+v", tc.body, got)
		}
		if tc.want == StatusUnlocked && (got.Region != "JP" || got.RegionSource != "chatgpt_trace") {
			t.Errorf("missing trace provenance: %+v", got)
		}
	}
}

func TestFirstStageChatGPTRegionConflict(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "cdn-cgi/trace") {
			io.WriteString(w, "loc=JP\n")
		} else {
			io.WriteString(w, `{"country":"US"}`)
		}
	}))
	defer srv.Close()
	tr := srv.Client().Transport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} // Test server handles multiple simulated hostnames.
	tr.DialContext = redirectToLocalServer(srv)
	defer tr.CloseIdleConnections()
	got := detectChatGPTWeb(context.Background(), &SharedEnv{BaseTransport: tr})
	if got.Status != StatusError || got.Err == nil || !strings.Contains(got.Err.Error(), "不一致") {
		t.Fatalf("conflict must be unknown: %+v", got)
	}
}

func TestFirstStageChatGPTSharedTraceRetriesAfterFailure(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		io.WriteString(w, "loc=JP\n")
	}))
	defer srv.Close()
	tr := srv.Client().Transport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} // Test server handles multiple simulated hostnames.
	tr.DialContext = redirectToLocalServer(srv)
	defer tr.CloseIdleConnections()
	env := &SharedEnv{BaseTransport: tr}
	if got := env.GetChatGPTTraceLoc(context.Background()); got != "" {
		t.Fatalf("failed first request returned %q", got)
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if got := env.GetChatGPTTraceLoc(context.Background()); got != "JP" {
				t.Errorf("got %q", got)
			}
		}()
	}
	wg.Wait()
	if got := calls.Load(); got != 2 {
		t.Fatalf("requests=%d, want 2", got)
	}
}

func TestFirstStageCanceledPlatformIsSkipped(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	results := RunAllTraced(ctx, &SharedEnv{}, []string{"netflix"}, 1, 1, 0, nil)
	got, ok := results["netflix"]
	if !ok || (got.Outcome() != "skipped" && !errors.Is(got.Err, context.Canceled)) {
		t.Fatalf("unexpected canceled result: %+v", results)
	}
}

func redirectToLocalServer(srv *httptest.Server) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", srv.Listener.Addr().String())
	}
}

func TestBahamutDeviceCookieAndEvidence(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
		want Status
	}{
		{"unlocked", `{"animeSn":37783}`, StatusUnlocked},
		{"empty animeSn", `{"animeSn":0}`, StatusError},
		{"invalid json", `animeSn`, StatusError},
		{"geo restriction", `{"error":"很抱歉！本節目因授權因素無法在您的所在地區播放。"}`, StatusLocked},
		{"ambiguous error", `{"error":"裝置驗證異常"}`, StatusError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/ajax/getdeviceid.php":
					http.SetCookie(w, &http.Cookie{Name: "device", Value: "test", Path: "/"})
					io.WriteString(w, `{"deviceid":"a&b"}`)
				case "/ajax/token.php":
					cookie, err := r.Cookie("device")
					if err != nil || cookie.Value != "test" || r.URL.Query().Get("device") != "a&b" || r.URL.Query().Get("sn") != "37783" {
						t.Errorf("device cookie or query missing")
						w.WriteHeader(http.StatusBadRequest)
						return
					}
					io.WriteString(w, tc.body)
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			defer srv.Close()
			tr := srv.Client().Transport.(*http.Transport).Clone()
			tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
			tr.DialContext = redirectToLocalServer(srv)
			defer tr.CloseIdleConnections()
			got := detectBahamut(context.Background(), &SharedEnv{BaseTransport: tr, LandingCountry: "US"})
			if got.Status != tc.want {
				t.Fatalf("got %+v, want status %v", got, tc.want)
			}
			if got.Status == StatusUnlocked && got.Region != "" {
				t.Fatalf("inferred region without service evidence: %+v", got)
			}
		})
	}
}

func TestFirstStageRegionalDiagnosticReasons(t *testing.T) {
	for _, tc := range []struct {
		code   int
		body   string
		reason string
	}{
		{403, "Forbidden", "forbidden_ambiguous"},
		{429, "slow down", "rate_limited"},
		{503, "server error", "http_error"},
		{200, "Just a moment... cf_chl_token", "challenge"},
		{200, `{}`, "invalid_response"},
		{200, `{"code":0}`, "no_stream"},
		{200, `{"code":-400}`, "business_error"},
		{200, `{"code":-404}`, "catalog_unavailable"},
		{200, `{"code":-352}`, "challenge"},
		{200, `{"code":-509}`, "rate_limited"},
		{200, `{"code":-10403}`, "business_error"},
	} {
		env, close := localEnv(t, tc.code, tc.body)
		got := detectBilibiliHKMCTW(context.Background(), env)
		close()
		if got.Status != StatusError || got.Reason != tc.reason || got.Outcome() != "unknown" {
			t.Errorf("code=%d body=%q got=%+v want reason=%s", tc.code, tc.body, got, tc.reason)
		}
	}
}

func TestBahamutHomepageWarmupDynamicSNAndNoOrigin(t *testing.T) {
	var sawHomepage atomic.Bool
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			sawHomepage.Store(true)
			http.SetCookie(w, &http.Cookie{Name: "waf_sess", Value: "ok", Path: "/"})
			_, _ = io.WriteString(w, `<a href="animeVideo.php?sn=41234">在播新番</a>`)
		case "/animeVideo.php":
			http.SetCookie(w, &http.Cookie{Name: "video_sess", Value: "v-ok", Path: "/"})
			_, _ = io.WriteString(w, `<html>player</html>`)
		case "/ajax/getdeviceid.php":
			if r.Header.Get("Origin") != "" || r.Referer() != "https://ani.gamer.com.tw/animeVideo.php?sn=41234" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			c1, e1 := r.Cookie("waf_sess")
			c2, e2 := r.Cookie("video_sess")
			if e1 != nil || c1.Value != "ok" || e2 != nil || c2.Value != "v-ok" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			_, _ = io.WriteString(w, `{"deviceid":"dev-1"}`)
		case "/ajax/token.php":
			if r.Header.Get("Origin") != "" || r.URL.Query().Get("sn") != "41234" {
				t.Errorf("token request Origin=%q sn=%q, want no Origin and sn=41234", r.Header.Get("Origin"), r.URL.Query().Get("sn"))
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_, _ = io.WriteString(w, `{"animeSn":0,"message":"本節目僅限台灣地區用戶觀看"}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	tr := srv.Client().Transport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	tr.DialContext = redirectToLocalServer(srv)
	defer tr.CloseIdleConnections()

	got := detectBahamut(context.Background(), &SharedEnv{BaseTransport: tr, LandingCountry: "US"})
	if !sawHomepage.Load() {
		t.Fatal("expected homepage warmup before AJAX calls")
	}
	if got.Status != StatusLocked {
		t.Fatalf("got %+v, want StatusLocked for Taiwan-only message", got)
	}
}

// TestBahamutHomepage403FallsBackToDefaultSN 验证首页被 WAF 403 拦截时，
// 回退到默认 sn 池（37783），仍能完成完整探测链并得到明确结论。
func TestBahamutHomepage403FallsBackToDefaultSN(t *testing.T) {
	var homepageHits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			homepageHits.Add(1)
			w.WriteHeader(http.StatusForbidden)
			return
		case "/animeVideo.php":
			if r.URL.Query().Get("sn") != "37783" {
				t.Errorf("unexpected sn=%q, want default 37783", r.URL.Query().Get("sn"))
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "video_sess", Value: "v-ok", Path: "/"})
			_, _ = io.WriteString(w, `<html>player</html>`)
		case "/ajax/getdeviceid.php":
			if r.Referer() != "https://ani.gamer.com.tw/animeVideo.php?sn=37783" {
				t.Errorf("unexpected referer=%q", r.Referer())
				w.WriteHeader(http.StatusForbidden)
				return
			}
			c, _ := r.Cookie("video_sess")
			if c == nil || c.Value != "v-ok" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			_, _ = io.WriteString(w, `{"deviceid":"dev-1"}`)
		case "/ajax/token.php":
			if r.URL.Query().Get("sn") != "37783" {
				t.Errorf("unexpected sn=%q", r.URL.Query().Get("sn"))
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			_, _ = io.WriteString(w, `{"animeSn":12345}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	tr := srv.Client().Transport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	tr.DialContext = redirectToLocalServer(srv)
	defer tr.CloseIdleConnections()

	got := detectBahamut(context.Background(), &SharedEnv{BaseTransport: tr, LandingCountry: "US"})
	if homepageHits.Load() != 1 {
		t.Fatalf("expected homepage accessed once, got %d", homepageHits.Load())
	}
	if got.Status != StatusUnlocked {
		t.Fatalf("got %+v, want StatusUnlocked", got)
	}
}

// TestBahamutGetdeviceid403RetrySuccess 验证 getdeviceid 首次 403 后重试成功，
// 不应一次 403 就放弃整个节点。
func TestBahamutGetdeviceid403RetrySuccess(t *testing.T) {
	var gdHits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			http.SetCookie(w, &http.Cookie{Name: "waf_sess", Value: "ok", Path: "/"})
			_, _ = io.WriteString(w, `<a href="animeVideo.php?sn=99999">新番</a>`)
		case "/animeVideo.php":
			http.SetCookie(w, &http.Cookie{Name: "video_sess", Value: "v-ok", Path: "/"})
			_, _ = io.WriteString(w, `<html>player</html>`)
		case "/ajax/getdeviceid.php":
			gdHits.Add(1)
			if gdHits.Load() == 1 {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			c1, _ := r.Cookie("waf_sess")
			c2, _ := r.Cookie("video_sess")
			if c1 == nil || c1.Value != "ok" || c2 == nil || c2.Value != "v-ok" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			_, _ = io.WriteString(w, `{"deviceid":"dev-1"}`)
		case "/ajax/token.php":
			_, _ = io.WriteString(w, `{"animeSn":555}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	tr := srv.Client().Transport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	tr.DialContext = redirectToLocalServer(srv)
	defer tr.CloseIdleConnections()

	got := detectBahamut(context.Background(), &SharedEnv{BaseTransport: tr, LandingCountry: "US"})
	if gdHits.Load() != 2 {
		t.Fatalf("expected getdeviceid called twice, got %d", gdHits.Load())
	}
	if got.Status != StatusUnlocked {
		t.Fatalf("got %+v, want StatusUnlocked", got)
	}
}

// TestBahamutMultiSNPoolFallback 验证多 sn 候选池：首个 sn 返回 insufficient_evidence，
// 应继续尝试下一个 sn，直到获得明确结论。
func TestBahamutMultiSNPoolFallback(t *testing.T) {
	var tokenCalls atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			_, _ = io.WriteString(w, `<a href="animeVideo.php?sn=11111"><a href="animeVideo.php?sn=22222">`)
		case "/animeVideo.php":
			_, _ = io.WriteString(w, `<html>player</html>`)
		case "/ajax/getdeviceid.php":
			_, _ = io.WriteString(w, `{"deviceid":"dev-1"}`)
		case "/ajax/token.php":
			tokenCalls.Add(1)
			sn := r.URL.Query().Get("sn")
			switch sn {
			case "11111":
				_, _ = io.WriteString(w, `{"animeSn":0,"message":"无明确证据"}`)
			case "22222":
				_, _ = io.WriteString(w, `{"animeSn":555}`)
			default:
				t.Errorf("unexpected token sn=%q", sn)
				w.WriteHeader(http.StatusBadRequest)
			}
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()
	tr := srv.Client().Transport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	tr.DialContext = redirectToLocalServer(srv)
	defer tr.CloseIdleConnections()

	got := detectBahamut(context.Background(), &SharedEnv{BaseTransport: tr, LandingCountry: "US"})
	if tokenCalls.Load() != 2 {
		t.Fatalf("expected token called for two sn candidates, got %d", tokenCalls.Load())
	}
	if got.Status != StatusUnlocked {
		t.Fatalf("got %+v, want StatusUnlocked from second sn candidate", got)
	}
}

// TestBahamutDeniedPatternsVariant 验证简体中文/英文等非繁体地区拒绝文案，
// 也应被识别为明确地区锁区（×），而非误判为「证据不足」。
func TestBahamutDeniedPatternsVariant(t *testing.T) {
	cases := []struct {
		name  string
		token string
	}{
		{"simplified_chinese", `{"animeSn":0,"message":"本动画仅限台湾地区播放"}`},
		{"english", `{"animeSn":0,"error":"","message":"only available in Taiwan"}`},
		{"traditional_keywords", `{"animeSn":0,"error":"","message":"本節目僅限台灣地區播放"}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/":
					_, _ = io.WriteString(w, `<a href="animeVideo.php?sn=37783">新番</a>`)
				case "/animeVideo.php":
					_, _ = io.WriteString(w, `<html>player</html>`)
				case "/ajax/getdeviceid.php":
					_, _ = io.WriteString(w, `{"deviceid":"dev-1"}`)
				case "/ajax/token.php":
					_, _ = io.WriteString(w, tc.token)
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			defer srv.Close()
			tr := srv.Client().Transport.(*http.Transport).Clone()
			tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
			tr.DialContext = redirectToLocalServer(srv)
			defer tr.CloseIdleConnections()

			got := detectBahamut(context.Background(), &SharedEnv{BaseTransport: tr, LandingCountry: "US"})
			if got.Status != StatusLocked {
				t.Fatalf("got %+v, want StatusLocked for denied variant %q", got, tc.token)
			}
		})
	}
}
