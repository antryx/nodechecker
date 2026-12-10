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
					if err != nil || cookie.Value != "test" || r.URL.Query().Get("device") != "a&b" {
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

func TestBahamutChallengeFailsFastWithoutSleepingTimeout(t *testing.T) {
	var ajaxHits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ajax/getdeviceid.php" {
			ajaxHits.Add(1)
		}
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, "<html><title>Just a moment...</title></html>")
	}))
	defer srv.Close()
	tr := srv.Client().Transport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	tr.DialContext = redirectToLocalServer(srv)
	defer tr.CloseIdleConnections()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	start := time.Now()
	got := detectBahamut(ctx, &SharedEnv{BaseTransport: tr, LandingCountry: "US"})
	elapsed := time.Since(start)
	if got.Status != StatusError || got.Reason != "challenge" {
		t.Fatalf("got %+v, want StatusError/challenge", got)
	}
	if elapsed > 1500*time.Millisecond {
		t.Fatalf("bahamut challenge took too long (%v), expected fail-fast", elapsed)
	}
	if hits := ajaxHits.Load(); hits != 1 {
		t.Fatalf("expected single getdeviceid hit on challenge, got %d", hits)
	}
}
