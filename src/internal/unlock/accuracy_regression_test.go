package unlock

import (
	"context"
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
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
		{"region only", `[1,null,null,1,2,"USA"]`, StatusError},
		{"static restricted region", `[1,null,null,1,2,"CHN"]`, StatusError},
		{"partial flag", `45631641,null,true`, StatusError},
		{"complete feature flag", `[1,null,null,1,2,"USA"][45631641,null,true,null,null,null,"XgpeRd"]`, StatusUnlocked},
		{"contradictory flags", `[45700351,null,false,null,null,null,"edHLke"][45631641,null,true,null,null,null,"XgpeRd"]`, StatusError},
		{"invalid country", `[1,null,null,1,2,"ZZZ"][45631641,null,true,null,null,null,"XgpeRd"]`, StatusError},
		{"challenge", `Just a moment cf_chl [45631641,null,true,null,null,null,"XgpeRd"]`, StatusError},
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
