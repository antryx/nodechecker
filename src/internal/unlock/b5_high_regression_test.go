package unlock

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// b5RoundTripFunc keeps the Disney+ auxiliary-path regressions independent of
// a public network while exercising the real request/classification code.
type b5RoundTripFunc func(*http.Request) (*http.Response, error)

func (f b5RoundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func b5TestResponse(req *http.Request, status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Header:     make(http.Header),
		Body:       io.NopCloser(strings.NewReader(body)),
		Request:    req,
	}
}

func TestB5ChatGPTSessionBusinessErrorIsNotSuccess(t *testing.T) {
	for _, tc := range []struct {
		name       string
		body       string
		wantStatus Status
		wantReason string
	}{
		{name: "unknown error", body: `{"error":"upstream_busy"}`, wantStatus: StatusError, wantReason: "business_error"},
		{name: "unknown code", body: `{"code":"upstream_busy"}`, wantStatus: StatusError, wantReason: "business_error"},
		{name: "numeric success code", body: `{"code":200}`, wantStatus: StatusUnlocked, wantReason: "session_ok"},
		{name: "named success code", body: `{"code":"OK"}`, wantStatus: StatusUnlocked, wantReason: "session_ok"},
		{name: "zero error", body: `{"error":0}`, wantStatus: StatusUnlocked, wantReason: "session_ok"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			routes := chatGPTOKRoutes()
			routes["chatgpt.com/api/auth/session"] = chatGPTRoute{code: http.StatusOK, body: tc.body}
			env, cleanup := newChatGPTRouteEnv(t, routes, nil, nil)
			defer cleanup()
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			got := detectChatGPTWeb(ctx, env)
			if got.Status != tc.wantStatus || got.Reason != tc.wantReason {
				t.Fatalf("got status=%v reason=%q err=%v; want %v/%q", got.Status, got.Reason, got.Err, tc.wantStatus, tc.wantReason)
			}
			if tc.wantReason == "business_error" && normalizeUncertainReason(got) != "insufficient_evidence" {
				t.Fatalf("business error must remain uncertain, got category %q", normalizeUncertainReason(got))
			}
		})
	}
}

func TestB5ChatGPTBusinessErrorIsRetryable(t *testing.T) {
	routes := chatGPTOKRoutes()
	routes["chatgpt.com/api/auth/session"] = chatGPTRoute{code: http.StatusOK, body: `{"error":"upstream_busy"}`}
	var sessionCalls atomic.Int32
	env, cleanup := newChatGPTRouteEnv(t, routes, map[string]*atomic.Int32{
		"chatgpt.com/api/auth/session": &sessionCalls,
	}, nil)
	defer cleanup()

	first := env.assessChatGPTWeb(context.Background())
	if first.passed || first.reason != "business_error" {
		t.Fatalf("first response should be a business error, got %+v", first)
	}
	routes["chatgpt.com/api/auth/session"] = chatGPTRoute{code: http.StatusOK, body: `{}`}
	second := env.assessChatGPTWeb(context.Background())
	if !second.passed || second.reason != "session_ok" {
		t.Fatalf("business error was pinned in cache: %+v", second)
	}
	if got := sessionCalls.Load(); got != 2 {
		t.Fatalf("session requests=%d, want 2 after retry", got)
	}
}

func TestB5ChatGPTAppShellDoesNotUseFullTextBlockWords(t *testing.T) {
	routes := chatGPTOKRoutes()
	routes["chatgpt.com/api/auth/session"] = chatGPTRoute{code: http.StatusOK, body: `<html><head><title>ChatGPT</title></head><body>` +
		`<script src="https://cdn.oaistatic.com/app.js"></script>` +
		`<script>window.i18n={"region":"unsupported_country","challenge":"cf_chl","denied":"access denied"};</script>` +
		`</body></html>`}
	env, cleanup := newChatGPTRouteEnv(t, routes, nil, nil)
	defer cleanup()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	got := detectChatGPTWeb(ctx, env)
	if got.Status != StatusUnlocked || got.Reason != "document_only" || got.Note != "风控未验证" {
		t.Fatalf("application shell was misclassified from inline words: %+v", got)
	}
}

func TestB5ChatGPTAppShellDoesNotHideVisibleChallenge(t *testing.T) {
	shellPrefix := `<html><head><title>ChatGPT</title><script src="https://cdn.oaistatic.com/app.js"></script></head><body>`
	for _, tc := range []struct {
		name    string
		session chatGPTRoute
		home    *chatGPTRoute
	}{
		{
			name:    "session visible challenge",
			session: chatGPTRoute{code: http.StatusOK, body: shellPrefix + `Just a moment... cf_chl</body></html>`},
		},
		{
			name:    "home visible challenge",
			session: chatGPTRoute{code: http.StatusNotFound, body: `Not Found`},
			home:    &chatGPTRoute{code: http.StatusOK, body: shellPrefix + `Just a moment... cf_chl</body></html>`},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			routes := chatGPTOKRoutes()
			routes["chatgpt.com/api/auth/session"] = tc.session
			if tc.home != nil {
				routes["chatgpt.com/"] = *tc.home
			}
			env, cleanup := newChatGPTRouteEnv(t, routes, nil, nil)
			defer cleanup()
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			got := detectChatGPTWeb(ctx, env)
			if got.Status != StatusError || got.Reason != "challenge" {
				t.Fatalf("visible challenge was hidden by the app shell: %+v", got)
			}
		})
	}
}

func TestB5ChatGPTTruncatedHomeShellIsNotDocumentOnly(t *testing.T) {
	routes := chatGPTOKRoutes()
	routes["chatgpt.com/api/auth/session"] = chatGPTRoute{code: http.StatusNotFound, body: `Not Found`}
	routes["chatgpt.com/"] = chatGPTRoute{
		code: http.StatusOK,
		body: `<html><head><title>ChatGPT</title><script src="https://cdn.oaistatic.com/app.js"></script></head><body><div id="root"></div>` +
			strings.Repeat(" ", 768*1024),
	}
	env, cleanup := newChatGPTRouteEnv(t, routes, nil, nil)
	defer cleanup()

	got := env.assessChatGPTWeb(context.Background())
	if got.shellOK || got.passed || got.reason != "session_unverified" || !errors.Is(got.err, io.ErrUnexpectedEOF) {
		t.Fatalf("truncated home shell was accepted as complete evidence: %+v", got)
	}
}

func TestB5NetflixWaveDoesNotShareTitleRegion(t *testing.T) {
	aFinal := make(chan struct{})
	var aOnce sync.Once
	env, cleanup := netflixTestEnv(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/title/70143836":
			http.Redirect(w, r, "https://www.netflix.com/us-en/title/70143836", http.StatusMovedPermanently)
		case "/us-en/title/70143836":
			// The redirect callback has already run by the time the final
			// request reaches the server. Hold the sibling until this point so
			// the old shared redirectRegion bug is exercised deterministically.
			aOnce.Do(func() { close(aFinal) })
			_, _ = io.WriteString(w, netflixTestTitleHTML("70143836"))
		case "/title/81280792":
			select {
			case <-aFinal:
			case <-r.Context().Done():
				return
			case <-time.After(2 * time.Second):
				t.Error("timed out waiting for the first title redirect")
				return
			}
			time.Sleep(50 * time.Millisecond)
			body := strings.Replace(netflixTestTitleHTML("81280792"), "</body>", `<div data-uia="episodes">S1</div></body>`, 1)
			_, _ = io.WriteString(w, body)
		case "/title/80027042":
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, `<html><head></head><body>page-404</body></html>`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	})
	defer cleanup()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	got := detectNetflix(ctx, env)
	if got.Status != StatusUnlocked || got.Reason != "netflix_licensed_ok" {
		t.Fatalf("expected the strong title to remain available: %+v", got)
	}
	// The strong title has no region of its own. It must not inherit the
	// US region from the other title's redirect.
	if got.Region != "" || got.RegionSource != "" {
		t.Fatalf("region leaked across title probes: region=%q source=%q evidence=%s", got.Region, got.RegionSource, got.Evidence)
	}
}

func TestB5IPProfileTimeoutIsNotCachedAndIsRetried(t *testing.T) {
	const ip = "198.51.100.253"
	const country = "US"
	key := ipProfileCacheKey(ip, country)
	ipProfileCache.Delete(key)
	t.Cleanup(func() { ipProfileCache.Delete(key) })

	var scamDials atomic.Int32
	tr := newRoutedTLSTransport(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Host {
		case "my.ippure.com":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"ip":"`+ip+`","countryCode":"US","fraudScore":5,"isResidential":false,"isBroadcast":true}`)
		case "scamalytics.com":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = io.WriteString(w, "Fraud Score: 12")
		default:
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	baseDial := tr.DialContext
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if strings.HasPrefix(addr, "scamalytics.com:") && scamDials.Add(1) == 1 {
			return nil, context.DeadlineExceeded
		}
		return baseDial(ctx, network, addr)
	}
	newEnv := func() *SharedEnv {
		return &SharedEnv{BaseTransport: tr, LandingIP: ip, LandingCountry: country, IPApiURL: "off", IPHTTPSURL: "off"}
	}

	first := newEnv().getOrFetchIPProfile(context.Background())
	if first == nil {
		t.Fatal("first profile call returned nil")
	}
	if _, cached := ipProfileCache.Load(key); cached {
		t.Fatal("timeout profile remained in the process-wide cache")
	}
	_ = newEnv().getOrFetchIPProfile(context.Background())
	if got := scamDials.Load(); got < 2 {
		t.Fatalf("timeout profile was reused instead of retried; scamalytics dials=%d", got)
	}
}

func TestB5ChatGPTTraceRejectsForeignRedirect(t *testing.T) {
	routes := chatGPTOKRoutes()
	routes["chatgpt.com/cdn-cgi/trace"] = chatGPTRoute{
		code: http.StatusFound,
		headers: map[string]string{
			"Location": "https://foreign.example/trace",
		},
	}
	routes["foreign.example/trace"] = chatGPTRoute{code: http.StatusOK, body: "loc=US\n"}
	env, cleanup := newChatGPTRouteEnv(t, routes, nil, nil)
	defer cleanup()

	loc, err := env.getChatGPTTrace(context.Background())
	if err == nil || loc != "" {
		t.Fatalf("foreign trace response was accepted: loc=%q err=%v", loc, err)
	}
	if env.chatGPTLoc != "" {
		t.Fatalf("foreign trace response was cached as official region: %q", env.chatGPTLoc)
	}

	// A later official response must be able to retry instead of being hidden
	// by the rejected redirect.
	routes["chatgpt.com/cdn-cgi/trace"] = chatGPTRoute{code: http.StatusOK, body: "loc=DE\n"}
	loc, err = env.getChatGPTTrace(context.Background())
	if err != nil || loc != "DE" {
		t.Fatalf("official retry failed: loc=%q err=%v", loc, err)
	}
}

func TestB5ChatGPTComplianceRejectsForeignRedirect(t *testing.T) {
	routes := chatGPTOKRoutes()
	routes["api.openai.com/compliance/cookie_requirements"] = chatGPTRoute{
		code: http.StatusFound,
		headers: map[string]string{
			"Location": "https://foreign.example/compliance",
		},
	}
	routes["foreign.example/compliance"] = chatGPTRoute{code: http.StatusOK, body: `{"country":"HK"}`}
	routes["chatgpt.com/cdn-cgi/trace"] = chatGPTRoute{code: http.StatusServiceUnavailable}
	env, cleanup := newChatGPTRouteEnv(t, routes, nil, nil)
	defer cleanup()

	got := env.probeChatGPTRegion(context.Background())
	if got.locked || got.reason != "foreign_redirect" || got.err == nil {
		t.Fatalf("foreign compliance response was accepted as region evidence: %+v", got)
	}
}

func TestB5ClaudeChallengeDoesNotWashRestrictedRegion(t *testing.T) {
	for _, tc := range []struct {
		name          string
		bootstrapCode int
		bootstrapBody string
		wantStatus    Status
		wantReason    string
		wantRegion    string
		wantSource    string
	}{
		{name: "bootstrap still restricted", bootstrapCode: http.StatusOK, bootstrapBody: `{"statsig":{"user":{"country":"HK"}}}`, wantStatus: StatusError, wantReason: "region_conflict", wantRegion: "HK", wantSource: "claude_bootstrap"},
		{name: "bootstrap unavailable", bootstrapCode: http.StatusForbidden, bootstrapBody: `Forbidden`, wantStatus: StatusError, wantReason: "region_conflict", wantRegion: "HK", wantSource: "claude_trace"},
		{name: "backend explicitly allowed", bootstrapCode: http.StatusOK, bootstrapBody: `{"statsig":{"user":{"country":"US"}}}`, wantStatus: StatusUnlocked, wantReason: "api_region_allowed", wantRegion: "US", wantSource: "claude_bootstrap"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			routes := map[string]chatGPTRoute{
				"claude.ai/cdn-cgi/trace":     {code: http.StatusOK, body: "loc=HK\n"},
				"claude.ai/login":             {code: http.StatusForbidden, body: `Just a moment... cf_chl`, headers: map[string]string{"cf-mitigated": "challenge"}},
				"claude.ai/api/bootstrap":     {code: tc.bootstrapCode, body: tc.bootstrapBody},
				"api.anthropic.com/v1/models": {code: http.StatusUnauthorized, body: `{"type":"error","error":{"type":"authentication_error"}}`},
			}
			env, cleanup := newChatGPTRouteEnv(t, routes, nil, nil)
			defer cleanup()
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			defer cancel()
			got := detectClaude(ctx, env)
			if got.Status != tc.wantStatus || got.Reason != tc.wantReason || got.Region != tc.wantRegion || got.RegionSource != tc.wantSource {
				t.Fatalf("got status=%v reason=%q region=%q source=%q err=%v; want %v/%q %s/%s", got.Status, got.Reason, got.Region, got.RegionSource, got.Err, tc.wantStatus, tc.wantReason, tc.wantRegion, tc.wantSource)
			}
		})
	}
}

func TestB5DisneyAuxiliary5xxIsNotLocationLock(t *testing.T) {
	const (
		accessToken = "0123456789abcdef0123456789abcdef"
		assertion   = "CANARY_ASSERTION_abcdefghijabcdefghijabcd"
	)
	locationBody := `{"errors":[{"code":"forbidden-location"}]}`

	t.Run("public graphql", func(t *testing.T) {
		cli := &http.Client{Transport: b5RoundTripFunc(func(req *http.Request) (*http.Response, error) {
			return b5TestResponse(req, http.StatusServiceUnavailable, locationBody), nil
		})}
		got := probeDisneyPublic(context.Background(), cli, accessToken)
		if got.code != "http_error" {
			t.Fatalf("5xx body was upgraded to a location conclusion: %+v", got)
		}
	})

	t.Run("legacy devices", func(t *testing.T) {
		cli := &http.Client{Transport: b5RoundTripFunc(func(req *http.Request) (*http.Response, error) {
			return b5TestResponse(req, http.StatusServiceUnavailable, locationBody), nil
		})}
		dev, _, _ := probeDisneyLegacy(context.Background(), cli, disneyBrowserPubKey, "builtin", disneyWebClientID)
		if dev.code != "http_error" {
			t.Fatalf("5xx devices body was upgraded to a location conclusion: %+v", dev)
		}
	})

	t.Run("legacy token", func(t *testing.T) {
		cli := &http.Client{Transport: b5RoundTripFunc(func(req *http.Request) (*http.Response, error) {
			if req.URL.Path == "/devices" {
				return b5TestResponse(req, http.StatusOK, `{"assertion":"`+assertion+`"}`), nil
			}
			return b5TestResponse(req, http.StatusServiceUnavailable, locationBody), nil
		})}
		_, tok, _ := probeDisneyLegacy(context.Background(), cli, disneyBrowserPubKey, "builtin", disneyWebClientID)
		if tok.code != "http_error" {
			t.Fatalf("5xx token body was upgraded to a location conclusion: %+v", tok)
		}
	})
}
