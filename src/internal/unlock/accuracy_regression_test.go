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
	wantReasons := map[string]string{
		"partial flag": "contradictory_flags",
		"contradictory flags on restricted region": "contradictory_flags",
	}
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
		{"partial flag", "CN", `[1,null,null,1,2,"CHN"][45631641,null,true,null,null,null,"XgpeRd"]`, StatusError},
		{"complete feature flag", "US", `[1,null,null,1,2,"USA"][45631641,null,true,null,null,null,"XgpeRd"]`, StatusUnlocked},
		{"contradictory flags on restricted region", "CN", `[1,null,null,1,2,"CHN"][45700351,null,false,null,null,null,"edHLke"][45631641,null,true,null,null,null,"XgpeRd"]`, StatusError},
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
			wantReason := wantReasons[tc.name]
			if got := detectGemini(context.Background(), env); got.Status != tc.want || (wantReason != "" && got.Reason != wantReason) {
				t.Fatalf("got %+v want status=%v reason=%q", got, tc.want, wantReason)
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
				// 按路径分流：API 探针打 /v1/models，网页通道打 /login 与
				// /cdn-cgi/trace；web 用例的正文只在网页请求上返回。
				if r.URL.Path == "/v1/models" {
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
		name, target string
		loginCode    int
		loginBody    string
		want         Status
		wantTarget   bool
	}{
		{"official region page", "https://claude.com/app-unavailable-in-region", http.StatusFound, "", StatusLocked, false},
		{"official path with query", "https://claude.com/app-unavailable-in-region?locale=en", http.StatusFound, "", StatusLocked, false},
		{"official localized path", "https://claude.com/ja/app-unavailable-in-region", http.StatusFound, "", StatusLocked, false},
		{"legacy anthropic domain", "https://www.anthropic.com/app-unavailable-in-region", http.StatusFound, "", StatusLocked, false},
		{"unrelated marketing page", "https://claude.com/", http.StatusFound, "", StatusError, false},
		{"lookalike domain", "https://claude.com.example/app-unavailable-in-region", http.StatusFound, "", StatusError, false},
		{"direct rate limit", "", http.StatusTooManyRequests, "rate limited", StatusError, false},
		{"direct challenge", "", http.StatusForbidden, "Just a moment cf_chl", StatusError, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var fetchedTarget bool
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/cdn-cgi/trace" {
					_, _ = io.WriteString(w, "loc=US\n")
					return
				}
				if r.Host == "claude.ai" && r.URL.Path == "/login" {
					if tc.target != "" {
						http.Redirect(w, r, tc.target, tc.loginCode)
						return
					}
					w.WriteHeader(tc.loginCode)
					_, _ = io.WriteString(w, tc.loginBody)
					return
				}
				if r.URL.Path != "/v1/models" && r.URL.Path != "/api/bootstrap" {
					fetchedTarget = true
				}
				w.WriteHeader(http.StatusOK)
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
			if fetchedTarget != tc.wantTarget {
				t.Fatalf("fetchedTarget=%v want %v", fetchedTarget, tc.wantTarget)
			}
		})
	}
}

func TestAccuracyClaudeAPIFallbackAndRegionProvenance(t *testing.T) {
	t.Run("request not allowed json locks", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/cdn-cgi/trace":
				_, _ = io.WriteString(w, "loc=HK\n")
			case "/login":
				w.Header().Set("cf-mitigated", "challenge")
				w.WriteHeader(http.StatusForbidden)
			case "/api/bootstrap":
				_, _ = io.WriteString(w, `{"statsig":{"user":{"country":"HK"}}}`)
			case "/v1/models":
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusForbidden)
				_, _ = io.WriteString(w, `{"type":"error","error":{"type":"forbidden","message":"Request not allowed"}}`)
			}
		}))
		defer srv.Close()
		tr := srv.Client().Transport.(*http.Transport).Clone()
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
		tr.DialContext = redirectToLocalServer(srv)
		defer tr.CloseIdleConnections()
		got := detectClaude(context.Background(), &SharedEnv{BaseTransport: tr, LandingCountry: "US"})
		if got.Status != StatusLocked || got.Reason != "api_region_or_ip_blocked" || got.Region != "HK" || got.RegionSource != "claude_bootstrap" {
			t.Fatalf("unexpected locked result: %+v", got)
		}
	})

	t.Run("web hard 403 not washed white by api 401", func(t *testing.T) {
		var modelsCalled bool
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/cdn-cgi/trace":
				_, _ = io.WriteString(w, "loc=US\n")
			case "/login":
				w.WriteHeader(http.StatusForbidden)
				_, _ = io.WriteString(w, `<html><title>Attention Required!</title>Sorry, you have been blocked</html>`)
			case "/v1/models":
				modelsCalled = true
				w.WriteHeader(http.StatusUnauthorized)
			}
		}))
		defer srv.Close()
		tr := srv.Client().Transport.(*http.Transport).Clone()
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
		tr.DialContext = redirectToLocalServer(srv)
		defer tr.CloseIdleConnections()
		got := detectClaude(context.Background(), &SharedEnv{BaseTransport: tr})
		if got.Status != StatusError || got.Reason != "web_hard_blocked" || modelsCalled {
			t.Fatalf("hard block must not wash white (modelsCalled=%v): %+v", modelsCalled, got)
		}
	})

	t.Run("static blocked trace cross-checked with api and bootstrap", func(t *testing.T) {
		for _, tc := range []struct {
			name       string
			apiCode    int
			apiBody    string
			bootCC     string
			wantStatus Status
			wantReason string
			wantCell   string
		}{
			{"api denies -> locked", http.StatusForbidden, `{"type":"error","error":{"type":"forbidden","message":"Request not allowed"}}`, "HK", StatusLocked, "api_region_or_ip_blocked", "×"},
			{"bootstrap confirms allowed -> unlocked", http.StatusUnauthorized, `{"type":"error","error":{"type":"authentication_error"}}`, "US", StatusUnlocked, "bootstrap_region_allowed", "√ US"},
			{"bootstrap still blocked -> conflict", http.StatusUnauthorized, `{"type":"error","error":{"type":"authentication_error"}}`, "HK", StatusError, "region_conflict", "-"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					switch r.URL.Path {
					case "/cdn-cgi/trace":
						_, _ = io.WriteString(w, "loc=HK\n")
					case "/login":
						_, _ = io.WriteString(w, "<title>Claude</title><form>Sign in</form>")
					case "/api/bootstrap":
						_, _ = io.WriteString(w, `{"statsig":{"user":{"country":"`+tc.bootCC+`"}}}`)
					case "/v1/models":
						w.WriteHeader(tc.apiCode)
						_, _ = io.WriteString(w, tc.apiBody)
					}
				}))
				defer srv.Close()
				tr := srv.Client().Transport.(*http.Transport).Clone()
				tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
				tr.DialContext = redirectToLocalServer(srv)
				defer tr.CloseIdleConnections()
				got := detectClaude(context.Background(), &SharedEnv{BaseTransport: tr})
				if got.Status != tc.wantStatus || got.Reason != tc.wantReason || got.FormatCellWithRegion(true) != tc.wantCell {
					t.Fatalf("got %+v cell=%q; want status=%v reason=%q cell=%q", got, got.FormatCellWithRegion(true), tc.wantStatus, tc.wantReason, tc.wantCell)
				}
			})
		}
	})

	t.Run("challenge provenance prefers bootstrap then trace then empty", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			trace   string
			bootCC  string
			wantCC  string
			wantSrc string
			cell    string
		}{
			{"bootstrap wins", "loc=US\n", "JP", "JP", "claude_bootstrap", "√ JP"},
			{"trace fallback", "loc=DE\n", "", "DE", "claude_trace", "√ DE"},
			{"landing never faked", "loc=XX\n", "", "", "", "√"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					switch r.URL.Path {
					case "/cdn-cgi/trace":
						_, _ = io.WriteString(w, tc.trace)
					case "/login":
						w.Header().Set("cf-mitigated", "challenge")
						w.WriteHeader(http.StatusForbidden)
					case "/api/bootstrap":
						if tc.bootCC != "" {
							_, _ = io.WriteString(w, `{"statsig":{"user":{"country":"`+tc.bootCC+`"}}}`)
							return
						}
						w.WriteHeader(http.StatusForbidden)
					case "/v1/models":
						w.WriteHeader(http.StatusUnauthorized)
					}
				}))
				defer srv.Close()
				tr := srv.Client().Transport.(*http.Transport).Clone()
				tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
				tr.DialContext = redirectToLocalServer(srv)
				defer tr.CloseIdleConnections()
				got := detectClaude(context.Background(), &SharedEnv{BaseTransport: tr, LandingCountry: "IT"})
				if got.Status != StatusUnlocked || got.Region != tc.wantCC || got.RegionSource != tc.wantSrc || got.FormatCellWithRegion(true) != tc.cell {
					t.Fatalf("got %+v cell=%q", got, got.FormatCellWithRegion(true))
				}
			})
		}
	})

	t.Run("bootstrap 403 region_unavailable", func(t *testing.T) {
		const bootBlockedBody = `{"type":"error","error":{"type":"permission_error","message":"Claude isn't available in your region.","details":{"error_code":"region_unavailable","error_visibility":"user_facing","action":"contact_support"}}}`
		for _, tc := range []struct {
			name       string
			loginCode  int
			loginCF    string
			loginBody  string
			trace      string
			bootCF     string
			bootBody   string
			apiCode    int
			apiBody    string
			wantStatus Status
			wantReason string
			wantRegion string
			wantSrc    string
			wantCell   string
		}{
			{
				name:       "challenge + bootstrap region_unavailable overrides api 401",
				loginCode:  http.StatusForbidden,
				loginCF:    "challenge",
				trace:      "loc=HK\n",
				bootBody:   bootBlockedBody,
				apiCode:    http.StatusUnauthorized,
				apiBody:    `{"type":"error","error":{"type":"authentication_error"}}`,
				wantStatus: StatusLocked,
				wantReason: "bootstrap_region_blocked",
				wantRegion: "HK",
				wantSrc:    "claude_trace",
				wantCell:   "×",
			},
			{
				name:       "challenge + bootstrap region_unavailable settles api error",
				loginCode:  http.StatusForbidden,
				loginCF:    "challenge",
				trace:      "loc=HK\n",
				bootBody:   bootBlockedBody,
				apiCode:    http.StatusTooManyRequests,
				wantStatus: StatusLocked,
				wantReason: "bootstrap_region_blocked",
				wantRegion: "HK",
				wantSrc:    "claude_trace",
				wantCell:   "×",
			},
			{
				name:       "challenge + bootstrap region_unavailable with api 403",
				loginCode:  http.StatusForbidden,
				loginCF:    "challenge",
				trace:      "loc=HK\n",
				bootBody:   bootBlockedBody,
				apiCode:    http.StatusForbidden,
				apiBody:    `{"type":"error","error":{"type":"forbidden","message":"Request not allowed"}}`,
				wantStatus: StatusLocked,
				wantReason: "bootstrap_region_blocked",
				wantRegion: "HK",
				wantSrc:    "claude_trace",
				wantCell:   "×",
			},
			{
				name:       "static blocked trace + bootstrap region_unavailable locks even on api 401",
				loginCode:  http.StatusOK,
				loginBody:  "<title>Claude</title><form>Sign in</form>",
				trace:      "loc=HK\n",
				bootBody:   bootBlockedBody,
				apiCode:    http.StatusUnauthorized,
				apiBody:    `{"type":"error","error":{"type":"authentication_error"}}`,
				wantStatus: StatusLocked,
				wantReason: "bootstrap_region_blocked",
				wantRegion: "HK",
				wantSrc:    "claude_trace",
				wantCell:   "×",
			},
			{
				name:       "bootstrap region_unavailable with cf-mitigated ignored",
				loginCode:  http.StatusForbidden,
				loginCF:    "challenge",
				trace:      "loc=US\n",
				bootCF:     "challenge",
				bootBody:   bootBlockedBody,
				apiCode:    http.StatusUnauthorized,
				apiBody:    `{"type":"error","error":{"type":"authentication_error"}}`,
				wantStatus: StatusUnlocked,
				wantReason: "api_region_allowed",
				wantRegion: "US",
				wantSrc:    "claude_trace",
				wantCell:   "√ US",
			},
			{
				name:       "bootstrap other permission_error code ignored",
				loginCode:  http.StatusForbidden,
				loginCF:    "challenge",
				trace:      "loc=US\n",
				bootBody:   `{"type":"error","error":{"type":"permission_error","message":"Denied","details":{"error_code":"account_disabled"}}}`,
				apiCode:    http.StatusUnauthorized,
				apiBody:    `{"type":"error","error":{"type":"authentication_error"}}`,
				wantStatus: StatusUnlocked,
				wantReason: "api_region_allowed",
				wantRegion: "US",
				wantSrc:    "claude_trace",
				wantCell:   "√ US",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					switch r.URL.Path {
					case "/cdn-cgi/trace":
						_, _ = io.WriteString(w, tc.trace)
					case "/login":
						if tc.loginCF != "" {
							w.Header().Set("cf-mitigated", tc.loginCF)
						}
						w.WriteHeader(tc.loginCode)
						_, _ = io.WriteString(w, tc.loginBody)
					case "/api/bootstrap":
						w.Header().Set("Content-Type", "application/json")
						if tc.bootCF != "" {
							w.Header().Set("cf-mitigated", tc.bootCF)
						}
						w.WriteHeader(http.StatusForbidden)
						_, _ = io.WriteString(w, tc.bootBody)
					case "/v1/models":
						w.Header().Set("Content-Type", "application/json")
						w.WriteHeader(tc.apiCode)
						_, _ = io.WriteString(w, tc.apiBody)
					}
				}))
				defer srv.Close()
				tr := srv.Client().Transport.(*http.Transport).Clone()
				tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
				tr.DialContext = redirectToLocalServer(srv)
				defer tr.CloseIdleConnections()
				got := detectClaude(context.Background(), &SharedEnv{BaseTransport: tr, LandingCountry: "US"})
				if got.Status != tc.wantStatus || got.Reason != tc.wantReason || got.Region != tc.wantRegion || got.RegionSource != tc.wantSrc || got.FormatCellWithRegion(true) != tc.wantCell {
					t.Fatalf("got %+v cell=%q; want status=%v reason=%q region=%q src=%q cell=%q",
						got, got.FormatCellWithRegion(true), tc.wantStatus, tc.wantReason, tc.wantRegion, tc.wantSrc, tc.wantCell)
				}
			})
		}
	})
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

func TestNormalizeUncertainReason(t *testing.T) {
	for _, tc := range []struct {
		res  Result
		want string
	}{
		{Result{Status: StatusError, RawValue: "未知"}, "insufficient_evidence"},
		{Result{Status: StatusError, RawValue: "未核全", Reason: "risk_partial"}, "insufficient_evidence"},
		{Result{Status: StatusError, RawValue: "-", Err: errIPIntelUnavailable}, "request_error"},
		{Result{Status: StatusError, Err: context.DeadlineExceeded}, "timeout"},
		{Result{Status: StatusError, Reason: "forbidden_ambiguous"}, "challenge"},
		{Result{Status: StatusError, Reason: "bot_detected"}, "challenge"},
		{Result{Status: StatusError, Reason: "rate_limited"}, "challenge"},
		{Result{Status: StatusError, Reason: "http_error"}, "request_error"},
		{Result{Status: StatusError, Err: errors.New("TLS handshake timeout")}, "timeout"},
		{Result{Status: StatusError, Err: errors.New("read: connection reset by peer")}, "request_error"},
		{Result{Status: StatusError, Reason: "soft_block_shell", Err: errors.New("TikTok 仅下发 app-context 空壳")}, "challenge"},
		{Result{Status: StatusError, Reason: "login_wall", Err: errors.New("TikTok 匿名访问进入 /login，缺少可验证内容")}, "insufficient_evidence"},
		{Result{Status: StatusError, Reason: "suspect_region", Err: errors.New("TikTok 自识别地区 HK 在停用名单，缺少独立印证")}, "insufficient_evidence"},
		{Result{Status: StatusError, Reason: "insufficient_evidence", Err: errors.New("页面缺少可验证的水合状态")}, "insufficient_evidence"},
	} {
		if got := normalizeUncertainReason(tc.res); got != tc.want {
			t.Errorf("normalizeUncertainReason(%+v) = %q, want %q", tc.res, got, tc.want)
		}
	}
	for _, res := range []Result{
		{Status: StatusUnlocked, Region: "US"},
		{Status: StatusLocked},
		{Status: StatusSkipped, Err: context.Canceled},
		{Status: StatusError, RawValue: "无"},
	} {
		settleUncertainReason(&res, false)
		if res.Reason != "" {
			t.Errorf("definite or skipped result acquired an uncertain reason: %+v", res)
		}
	}
	if got := (Result{Status: StatusError, Err: context.Canceled}).Outcome(); got != "skipped" {
		t.Errorf("canceled result outcome = %q, want skipped", got)
	}
}

func TestClaudeRedirectPolicy(t *testing.T) {
	for _, tc := range []struct {
		target string
		want   error
	}{
		{"https://claude.ai/login", nil},
		{"https://claude.com/app-unavailable-in-region?locale=en", errClaudeRegionRedirect},
		{"https://claude.com/ja/app-unavailable-in-region", errClaudeRegionRedirect},
		{"https://www.anthropic.com/app-unavailable-in-region", errClaudeRegionRedirect},
		{"https://claude.com/other", http.ErrUseLastResponse},
		{"https://claude.com.example/app-unavailable-in-region", http.ErrUseLastResponse},
		{"https://claude.ai.evil.example/login", http.ErrUseLastResponse},
		{"http://claude.ai/login", http.ErrUseLastResponse},
		{"https://claude.ai:8443/login", http.ErrUseLastResponse},
	} {
		req, err := http.NewRequest(http.MethodGet, tc.target, nil)
		if err != nil {
			t.Fatal(err)
		}
		if got := claudeRedirectPolicy(req, []*http.Request{{}}); !errors.Is(got, tc.want) {
			t.Errorf("%s: got %v want %v", tc.target, got, tc.want)
		}
	}
}
