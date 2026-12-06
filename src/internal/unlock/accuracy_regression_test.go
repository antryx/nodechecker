package unlock

import (
	"context"
	"crypto/tls"
	"io"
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
