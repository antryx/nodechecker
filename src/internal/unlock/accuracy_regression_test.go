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
		name    string
		landing string
		body    string
		want    Status
	}{
		{"empty", "US", "", StatusError},
		{"region only", "US", `[1,null,null,1,2,"USA"]`, StatusUnlocked},
		// 页面地区与独立落地国同属受限/支持且无跨源反驳时的基础三分。
		{"static restricted region", "CN", `[1,null,null,1,2,"CHN"]`, StatusLocked},
		{"restricted region partial flag", "CN", `[1,null,null,1,2,"CHN"][45631641,null,true,null,null,null,"XgpeRd"]`, StatusError},
		{"restricted region suspect flags", "CN", `[1,null,null,1,2,"CHN"][45700351,null,true,null,null,null,"edHLke"][45631641,null,true,null,null,null,"XgpeRd"]`, StatusError},
		{"partial flag", "US", `45631641,null,true`, StatusError},
		{"complete feature flag", "US", `[1,null,null,1,2,"USA"][45631641,null,true,null,null,null,"XgpeRd"]`, StatusUnlocked},
		{"contradictory flags on restricted region", "US", `[45700351,null,false,null,null,null,"edHLke"][45631641,null,true,null,null,null,"XgpeRd"]`, StatusError},
		{"invalid country", "US", `[1,null,null,1,2,"ZZZ"][45631641,null,true,null,null,null,"XgpeRd"]`, StatusError},
		{"challenge", "US", `Just a moment cf_chl [45631641,null,true,null,null,null,"XgpeRd"]`, StatusError},
		// 落地国家为 US：备用正则提取到受限区代码但缺少第二独立源印证时保持不明确，不得误判 ×。
		{"alt blocked region conflicts landing", "US", `x,2,1,200,"RUS"`, StatusError},
		{"alt blocked region with flag conflicts landing", "US", `x,2,1,200,"CHN"[45631641,null,true,null,null,null,"XgpeRd"]`, StatusError},
		// 备用正则地区与落地国家一致（USA=US）且属支持范围时判可用。
		{"alt allowed region agrees landing", "US", `x,2,1,200,"USA"[45631641,null,true,null,null,null,"XgpeRd"]`, StatusUnlocked},
		// 2026-12 线上实测格式：JSON 映射表 \"id\":true（含转义引号）；旧数组格式仍须兼容。
		{"json map flags plain", "US", `[1,null,null,1,2,"USA"]{"45700351":true,"45631641":true}`, StatusUnlocked},
		{"json map flags escaped", "US", `[1,null,null,1,2,"USA"]{\"45700351\":true,\"45631641\":true}`, StatusUnlocked},
		{"json map single flag true", "US", `[1,null,null,1,2,"USA"]{\"45631641\":true}`, StatusUnlocked},
		{"json map flag false", "US", `[1,null,null,1,2,"USA"]{\"45700351\":false,\"45631641\":true}`, StatusUnlocked},
		{"json map flags all false", "US", `[1,null,null,1,2,"USA"]{\"45700351\":false,\"45631641\":false}`, StatusUnlocked},
		{"json map no flags", "US", `[1,null,null,1,2,"USA"]{"45700350":true,"45699667":true}`, StatusUnlocked},
		{"json map restricted region blocked", "CN", `[1,null,null,1,2,"CHN"]{\"45700351\":false,\"45631641\":false}`, StatusLocked},
		{"json map restricted region flags true", "CN", `[1,null,null,1,2,"CHN"]{\"45700351\":true,\"45631641\":true}`, StatusError},
		// 关键回归（#213）：EU 等支持地区功能标为 false / 缺失属正常，不能据此卡掉 √。
		{"eu landing with flags false", "IT", `[1,null,null,1,2,"ITA"]{\"45700351\":false,\"45631641\":false}`, StatusUnlocked},
		{"eu landing flags missing", "DE", `[1,null,null,1,2,"DEU"]`, StatusUnlocked},
		// 页面明确声明本地区不可用时直接判限制，即使地区代码不在名单。
		{"explicit unavailability text", "US", `[1,null,null,1,2,"USA"]Gemini isn't available in your country`, StatusLocked},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env, cleanup := geminiTestEnv(t, geminiTestRoutes{
				landing: tc.landing,
				gemini: func(w http.ResponseWriter, r *http.Request) {
					_, _ = io.WriteString(w, geminiTestDoc(tc.body))
				},
			})
			defer cleanup()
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
		{Result{Status: StatusError, Reason: "soft_block_shell", Err: errors.New("TikTok 仅下发 app-context 空壳")}, "风控"},
		{Result{Status: StatusError, Reason: "login_wall", Err: errors.New("TikTok 匿名访问进入 /login，缺少可验证内容")}, "证据不足"},
		{Result{Status: StatusError, Reason: "suspect_region", Err: errors.New("TikTok 自识别地区 HK 在停用名单，缺少独立印证")}, "证据不足"},
		{Result{Status: StatusError, Reason: "insufficient_evidence", Err: errors.New("页面缺少可验证的水合状态")}, "证据不足"},
	} {
		if got := tc.res.UncertainCategory(); got != tc.want {
			t.Errorf("UncertainCategory(%+v) = %q, want %q", tc.res, got, tc.want)
		}
	}
}

func TestClaudeRedirectPolicy(t *testing.T) {
	for _, tc := range []struct {
		target string
		allow  bool
	}{
		{"https://claude.ai/login", true},
		{"https://claude.com/app-unavailable-in-region?locale=en", true},
		{"https://claude.com/other", false},
		{"https://claude.ai.evil.example/login", false},
		{"http://claude.ai/login", false},
		{"https://claude.ai:8443/login", false},
	} {
		req, err := http.NewRequest(http.MethodGet, tc.target, nil)
		if err != nil {
			t.Fatal(err)
		}
		if got := claudeRedirectPolicy(req, []*http.Request{{}}); (got == nil) != tc.allow {
			t.Errorf("%s: %v", tc.target, got)
		}
	}
}
