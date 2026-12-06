package unlock

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestAccuracyClaudeBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name string
		code int
		body string
		want Status
	}{
		{"empty", 200, "", StatusError},
		{"generic login", 200, "login", StatusError},
		{"generic error", 200, "service unavailable", StatusError},
		{"realistic login markers", 200, "<title>Claude</title><form>Sign in</form>", StatusUnlocked},
		{"challenge with restriction text", 403, "Just a moment cf_chl app-unavailable-in-region", StatusError},
		{"rate limit with restriction text", 429, "app-unavailable-in-region", StatusError},
		{"explicit restriction", 403, "app-unavailable-in-region", StatusLocked},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env, close := localEnv(t, tc.code, tc.body)
			defer close()
			if got := detectClaude(context.Background(), env); got.Status != tc.want {
				t.Fatalf("got %+v want %v", got, tc.want)
			}
		})
	}
}

func TestAccuracyGeminiBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		want       Status
	}{
		{"empty", "", StatusError},
		{"region only", `[1,null,null,1,2,"USA"]`, StatusUnlocked},
		{"static restricted region", `[1,null,null,1,2,"CHN"]`, StatusLocked},
		{"restricted region partial flag", `[1,null,null,1,2,"CHN"][45631641,null,true,null,null,null,"XgpeRd"]`, StatusError},
		{"restricted region suspect flags", `[1,null,null,1,2,"CHN"][45700351,null,true,null,null,null,"edHLke"][45631641,null,true,null,null,null,"XgpeRd"]`, StatusError},
		{"partial flag", `45631641,null,true`, StatusError},
		{"complete feature flag", `[1,null,null,1,2,"USA"][45631641,null,true,null,null,null,"XgpeRd"]`, StatusUnlocked},
		{"contradictory flags on restricted region", `[45700351,null,false,null,null,null,"edHLke"][45631641,null,true,null,null,null,"XgpeRd"]`, StatusError},
		{"invalid country", `[1,null,null,1,2,"ZZZ"][45631641,null,true,null,null,null,"XgpeRd"]`, StatusError},
		{"challenge", `Just a moment cf_chl [45631641,null,true,null,null,null,"XgpeRd"]`, StatusError},
		// localEnv 的落地国家固定为 US：备用正则提取到封锁区代码但与落地国家
		// 在封锁属性上冲突时应判不明确（suspect_region），不得误判 ×。
		{"alt blocked region conflicts landing", `x,2,1,200,"RUS"`, StatusError},
		{"alt blocked region with flag conflicts landing", `x,2,1,200,"CHN"[45631641,null,true,null,null,null,"XgpeRd"]`, StatusError},
		// 备用正则地区与落地国家一致（USA=US）且页面地区在支持名单时判可用。
		{"alt allowed region agrees landing", `x,2,1,200,"USA"[45631641,null,true,null,null,null,"XgpeRd"]`, StatusUnlocked},
		// 2026-12 线上实测格式：功能标记不再是数组 [id,null,true,...]，
		// 而是 JSON 映射表 \"id\":true（页面内为转义引号）。旧格式回归仍须成立。
		{"json map flags plain", `[1,null,null,1,2,"USA"]{"45700351":true,"45631641":true}`, StatusUnlocked},
		{"json map flags escaped", `[1,null,null,1,2,"USA"]{\"45700351\":true,\"45631641\":true}`, StatusUnlocked},
		{"json map single flag true", `[1,null,null,1,2,"USA"]{\"45631641\":true}`, StatusUnlocked},
		{"json map flag false", `[1,null,null,1,2,"USA"]{\"45700351\":false,\"45631641\":true}`, StatusUnlocked},
		{"json map flags all false", `[1,null,null,1,2,"USA"]{\"45700351\":false,\"45631641\":false}`, StatusUnlocked},
		{"json map no flags", `[1,null,null,1,2,"USA"]{"45700350":true,"45699667":true}`, StatusUnlocked},
		{"json map restricted region blocked", `[1,null,null,1,2,"CHN"]{\"45700351\":false,\"45631641\":false}`, StatusLocked},
		{"json map restricted region flags true", `[1,null,null,1,2,"CHN"]{\"45700351\":true,\"45631641\":true}`, StatusError},
		// 关键回归（2026-12 线上实测）：功能标记在 EU 等支持地区本来就是 false，
		// 不能作为判可用的前提，否则支持地区整片落 missing_flags/contradictory_flags。
		{"eu landing with flags false", `[1,null,null,1,2,"ITA"]{\"45700351\":false,\"45631641\":false}`, StatusUnlocked},
		{"eu landing flags missing", `[1,null,null,1,2,"DEU"]`, StatusUnlocked},
		// 页面明确声明本地区不可用时直接判限制，即使地区代码不在名单。
		{"explicit unavailability text", `[1,null,null,1,2,"USA"]Gemini isn't available in your country`, StatusLocked},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env, close := localEnv(t, http.StatusOK, tc.body)
			defer close()
			if got := detectGemini(context.Background(), env); got.Status != tc.want {
				t.Fatalf("got %+v want %v", got, tc.want)
			}
		})
	}
}

// TestAccuracyClaudeAPIFallback 验证「网页被 Cloudflare 风控挡住时改用 API 端点判定」。
// localEnv 把所有请求（含 claude.ai 与 api.anthropic.com）都指向同一个测试服务器，
// 因此这里按「网页返回挑战页 / API 返回何种响应」的顺序模拟。
func TestAccuracyClaudeAPIFallback(t *testing.T) {
	cases := []struct {
		name   string
		web    string // 网页侧响应
		api    func(w http.ResponseWriter)
		want   Status
		note   string
		reason string
	}{
		{
			name: "challenge then api allows",
			web:  "Just a moment cf_chl",
			api: func(w http.ResponseWriter) {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = io.WriteString(w, `{"type":"error","error":{"type":"authentication_error","message":"x-api-key header is required"}}`)
			},
			want: StatusUnlocked, note: "风控未验证", reason: "api_region_allowed",
		},
		{
			name: "challenge then api region blocked",
			web:  "Just a moment cf_chl",
			api: func(w http.ResponseWriter) {
				w.WriteHeader(http.StatusForbidden)
				_, _ = io.WriteString(w, `{"type":"error","error":{"type":"permission_error","message":"Claude is not available in your region"}}`)
			},
			want: StatusLocked, reason: "api_region_blocked",
		},
		{
			name: "challenge then api ambiguous 403 keeps web reason",
			web:  "Just a moment cf_chl",
			api: func(w http.ResponseWriter) {
				w.WriteHeader(http.StatusForbidden)
				_, _ = io.WriteString(w, `{"error":"waf"}`)
			},
			want: StatusError, reason: "challenge",
		},
		{
			name: "challenge then api 429 keeps web reason",
			web:  "Just a moment cf_chl",
			api: func(w http.ResponseWriter) {
				w.WriteHeader(http.StatusTooManyRequests)
			},
			want: StatusError, reason: "challenge",
		},
		{
			name: "web conclusive not overridden",
			web:  "<title>Claude</title><form>Sign in</form>",
			api: func(w http.ResponseWriter) {
				w.WriteHeader(http.StatusForbidden)
				_, _ = io.WriteString(w, `not available in your region`)
			},
			want: StatusUnlocked,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				// 按路径分流：API 探针打 /v1/messages，网页通道打 /login 与
				// /cdn-cgi/trace；web 用例的正文只在网页请求上返回。
				if r.URL.Path == "/v1/messages" {
					tc.api(w)
					return
				}
				w.WriteHeader(http.StatusOK)
				_, _ = io.WriteString(w, tc.web)
			}))
			defer srv.Close()
			tr := &http.Transport{
				TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
				DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
					return (&net.Dialer{}).DialContext(ctx, "tcp", srv.Listener.Addr().String())
				},
			}
			defer tr.CloseIdleConnections()
			got := detectClaude(context.Background(), &SharedEnv{BaseTransport: tr, LandingCountry: "IT"})
			if got.Status != tc.want {
				t.Fatalf("got %+v want status %v", got, tc.want)
			}
			if tc.note != "" && got.Note != tc.note {
				t.Fatalf("got note %q want %q", got.Note, tc.note)
			}
			if tc.reason != "" && got.Reason != tc.reason {
				t.Fatalf("got reason %q want %q", got.Reason, tc.reason)
			}
		})
	}
}

func TestAccuracyYouTubeBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name, body string
		want       Status
		note       string
	}{
		{"marketing only", `Try it free`, StatusError, ""},
		{"region only", `"INNERTUBE_CONTEXT_GL":"US"`, StatusError, ""},
		{"error with region", `error "INNERTUBE_CONTEXT_GL":"US"`, StatusError, ""},
		{"premium page", `ytInitialData YouTube Premium "INNERTUBE_CONTEXT_GL":"US"`, StatusUnlocked, ""},
		{"not available premium page", `ytInitialData YouTube Premium is not available in your country "INNERTUBE_CONTEXT_GL":"US"`, StatusUnlocked, "无会员"},
		{"CN alone", `ytInitialData YouTube Premium "INNERTUBE_CONTEXT_GL":"CN"`, StatusError, ""},
		{"challenge", `Just a moment ytInitialData YouTube Premium`, StatusError, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env, close := localEnv(t, 200, tc.body)
			defer close()
			got := detectYouTube(context.Background(), env)
			if got.Status != tc.want || got.Note != tc.note {
				t.Fatalf("got %+v want %v %q", got, tc.want, tc.note)
			}
		})
	}
}

func TestAccuracyNetflixRateLimitWithMarker(t *testing.T) {
	env, close := localEnv(t, 429, "nsez-403")
	defer close()
	if got := detectNetflix(context.Background(), env); got.Status != StatusError {
		t.Fatalf("got %+v", got)
	}
}

func TestAccuracyForeignRedirects(t *testing.T) {
	for _, tc := range []struct {
		name   string
		detect func(context.Context, *SharedEnv) Result
		body   string
	}{
		{"Claude", detectClaude, "<title>Claude</title><form>Sign in</form>"},
		{"Gemini", detectGemini, `[45631641,null,true,null,null,null,"XgpeRd"]`},
		{"YouTube", detectYouTube, `ytInitialData YouTube Premium "INNERTUBE_CONTEXT_GL":"US"`},
		{"Netflix", detectNetflix, `<meta property="og:title" content="title">70143836 81280792`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Host != "foreign.example" {
					http.Redirect(w, r, "https://foreign.example/target", http.StatusFound)
					return
				}
				_, _ = io.WriteString(w, tc.body)
			}))
			defer srv.Close()
			tr := srv.Client().Transport.(*http.Transport).Clone()
			tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
			tr.DialContext = redirectToLocalServer(srv)
			defer tr.CloseIdleConnections()
			got := tc.detect(context.Background(), &SharedEnv{BaseTransport: tr})
			if got.Status != StatusError {
				t.Fatalf("foreign redirect returned %+v", got)
			}
		})
	}
}

func TestAccuracyClaudeOfficialRegionRedirect(t *testing.T) {
	for _, tc := range []struct {
		name, target, body string
		code               int
		want               Status
	}{
		{"official region page", "https://claude.com/app-unavailable-in-region", "App unavailable", 200, StatusLocked},
		{"official path with query", "https://claude.com/app-unavailable-in-region?locale=en", "App unavailable", 200, StatusLocked},
		{"unrelated marketing page", "https://claude.com/", "Claude login", 200, StatusError},
		{"lookalike domain", "https://claude.com.example/app-unavailable-in-region", "App unavailable", 200, StatusError},
		{"rate limit", "https://claude.com/app-unavailable-in-region", "rate limited", 429, StatusError},
		{"challenge", "https://claude.com/app-unavailable-in-region", "Just a moment cf_chl", 403, StatusError},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Host == "claude.ai" && r.URL.Path == "/login" {
					http.Redirect(w, r, tc.target, http.StatusFound)
					return
				}
				if r.URL.Path == "/cdn-cgi/trace" {
					_, _ = io.WriteString(w, "loc=US\n")
					return
				}
				w.WriteHeader(tc.code)
				_, _ = io.WriteString(w, tc.body)
			}))
			defer srv.Close()
			tr := srv.Client().Transport.(*http.Transport).Clone()
			tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
			tr.DialContext = redirectToLocalServer(srv)
			defer tr.CloseIdleConnections()
			got := detectClaude(context.Background(), &SharedEnv{BaseTransport: tr})
			if got.Status != tc.want {
				t.Fatalf("got %+v want %v", got, tc.want)
			}
		})
	}
}

func TestChatGPTWebComplianceBlockedCountryLocked(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "cdn-cgi/trace") {
			io.WriteString(w, "loc=RU\n")
		} else {
			io.WriteString(w, `{"country":"RU"}`)
		}
	}))
	defer srv.Close()
	tr := srv.Client().Transport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	tr.DialContext = redirectToLocalServer(srv)
	defer tr.CloseIdleConnections()
	got := detectChatGPTWeb(context.Background(), &SharedEnv{BaseTransport: tr})
	if got.Status != StatusLocked || got.Reason != "unsupported_region" {
		t.Fatalf("compliance blocked country got %+v", got)
	}
}

func TestYouTubePremiumEarlyStopOnSlowBody(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "www.youtube.com" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		flusher, _ := w.(http.Flusher)
		head := `<script>var ytInitialData = {};</script><title>YouTube Premium</title><script>ytcfg.set({"INNERTUBE_CONTEXT_GL":"TW"});</script>`
		_, _ = io.WriteString(w, head)
		// 写满 300KB 后，真实页面还剩约 700KB；模拟慢节点后续以极慢速度挂起
		pad := strings.Repeat(" ", 300*1024-len(head))
		_, _ = io.WriteString(w, pad)
		if flusher != nil {
			flusher.Flush()
		}
		select {
		case <-r.Context().Done():
		case <-time.After(5 * time.Second):
		}
	}))
	defer srv.Close()
	tr := srv.Client().Transport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	tr.DialContext = redirectToLocalServer(srv)
	defer tr.CloseIdleConnections()

	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	start := time.Now()
	got := detectYouTube(ctx, &SharedEnv{BaseTransport: tr})
	elapsed := time.Since(start)
	if got.Status != StatusUnlocked || got.Region != "TW" {
		t.Fatalf("got %+v, want unlocked TW", got)
	}
	if elapsed > 1200*time.Millisecond {
		t.Fatalf("YouTube waited for full slow body instead of early stop: took %v", elapsed)
	}
}

func TestUncertainCategoryNormalization(t *testing.T) {
	for _, tc := range []struct {
		res  Result
		want string
	}{
		{Result{Status: StatusUnlocked, Region: "US"}, ""},
		{Result{Status: StatusLocked}, ""},
		{Result{Status: StatusSkipped, Err: context.Canceled}, ""},
		{Result{Status: StatusError, RawValue: "未知"}, "证据不足"},
		{Result{Status: StatusError, RawValue: "-", Err: errIPIntelUnavailable}, "请求失败"},
		{Result{Status: StatusError, Err: context.DeadlineExceeded}, "超时"},
		{Result{Status: StatusError, Reason: "forbidden_ambiguous"}, "风控"},
		{Result{Status: StatusError, Reason: "bot_detected"}, "风控"},
		{Result{Status: StatusError, Reason: "rate_limited"}, "风控"},
		{Result{Status: StatusError, Reason: "http_error"}, "请求失败"},
		{Result{Status: StatusError, Err: errors.New("TLS handshake timeout")}, "超时"},
		{Result{Status: StatusError, Err: errors.New("read: connection reset by peer")}, "请求失败"},
	} {
		if got := tc.res.UncertainCategory(); got != tc.want {
			t.Errorf("UncertainCategory(%+v) = %q, want %q", tc.res, got, tc.want)
		}
	}
}
