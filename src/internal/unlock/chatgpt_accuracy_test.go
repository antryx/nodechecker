package unlock

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

type chatGPTRoute struct {
	code    int
	body    string
	headers map[string]string
}

func chatGPTOKRoutes() map[string]chatGPTRoute {
	return map[string]chatGPTRoute{
		"api.openai.com/compliance/cookie_requirements": {
			code: 200, body: `{"country":"US","cookie_consent_required":false}`,
		},
		"chatgpt.com/cdn-cgi/trace": {
			code: 200, body: "fl=abc\nloc=US\nhttp=http/2\n",
		},
		"chatgpt.com/api/auth/session": {
			code: 200, body: `{}`,
		},
		"chatgpt.com/": {
			code: 200, body: `<html><head><title>ChatGPT</title><script src="https://cdn.oaistatic.com/app.js"></script></head><body><div id="root"></div></body></html>`,
		},
	}
}

func newChatGPTRouteEnv(t *testing.T, routes map[string]chatGPTRoute, counts map[string]*atomic.Int32, inspect func(*http.Request)) (*SharedEnv, func()) {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := strings.ToLower(r.Host) + r.URL.Path
		if counts != nil {
			if c := counts[key]; c != nil {
				c.Add(1)
			}
		}
		if inspect != nil {
			inspect(r)
		}
		rt, ok := routes[key]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(w, "unexpected path")
			return
		}
		for k, v := range rt.headers {
			w.Header().Set(k, v)
		}
		w.WriteHeader(rt.code)
		_, _ = io.WriteString(w, rt.body)
	}))
	tr := srv.Client().Transport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} // 本地测试服务器同时模拟多个官方主机名
	tr.DialContext = redirectToLocalServer(srv)
	env := &SharedEnv{BaseTransport: tr}
	return env, func() {
		tr.CloseIdleConnections()
		srv.Close()
	}
}

func TestChatGPTWebEvidenceTiers(t *testing.T) {
	const chatGPTDocFallback = `<html><body>temporary</body></html>`
	cases := []struct {
		name         string
		session      chatGPTRoute
		home         *chatGPTRoute
		wantStatus   Status
		wantNote     string
		wantReason   string
		wantCategory string
	}{
		{
			name:       "anonymous session json passes without note",
			session:    chatGPTRoute{code: 200, body: "{}\n"},
			wantStatus: StatusUnlocked, wantReason: "session_ok",
		},
		{
			name:       "session json object passes",
			session:    chatGPTRoute{code: 200, body: `{"expires":null}`},
			wantStatus: StatusUnlocked, wantReason: "session_ok",
		},
		{
			name:       "session 200 json non-error fields with i18n words not misread",
			session:    chatGPTRoute{code: 200, body: `{"locale":"en","strings":["unsupported_country","access denied","captcha"]}`},
			wantStatus: StatusUnlocked, wantReason: "session_ok",
		},
		{
			name:       "session json non-error field with challenge marker is not a challenge page",
			session:    chatGPTRoute{code: 200, body: `{"strings":["cf_chl"]}`},
			wantStatus: StatusUnlocked, wantReason: "session_ok",
		},
		{
			name:       "session 200 json error field country code locks",
			session:    chatGPTRoute{code: 200, body: `{"error":{"code":"unsupported_country"}}`},
			wantStatus: StatusLocked, wantReason: "unsupported_region",
		},
		{
			name:       "home app shell inline i18n strings not misread as block or challenge",
			session:    chatGPTRoute{code: 404, body: `Not Found`},
			home:       &chatGPTRoute{code: 200, body: `<html><head><title>ChatGPT</title></head><body><div id="root"></div><script>window.__i18n={"unsupported_country":"OpenAI services are not available in your country","denied":"access denied","captcha":"captcha","widget":"cf-turnstile"};</script><script src="https://cdn.oaistatic.com/a.js"></script></body></html>`},
			wantStatus: StatusUnlocked, wantNote: "风控未验证", wantReason: "document_only",
		},
		{
			name:       "session cloudflare challenge is risk control not unlocked",
			session:    chatGPTRoute{code: 403, body: `<html><title>Just a moment...</title>cf_chl</html>`},
			wantStatus: StatusError, wantReason: "challenge", wantCategory: "challenge",
		},
		{
			name:       "session waf 1020 is risk control",
			session:    chatGPTRoute{code: 403, body: `Access denied Error code: 1020`},
			wantStatus: StatusError, wantReason: "challenge", wantCategory: "challenge",
		},
		{
			name:       "session 200 turnstile html is risk control",
			session:    chatGPTRoute{code: 200, body: `<html>Verify you are human cf-turnstile</html>`},
			wantStatus: StatusError, wantReason: "challenge", wantCategory: "challenge",
		},
		{
			name:       "session 429 is rate limited not unlocked",
			session:    chatGPTRoute{code: 429, body: `Too Many Requests`},
			wantStatus: StatusError, wantReason: "rate_limited", wantCategory: "challenge",
		},
		{
			name:       "session explicit country block is locked",
			session:    chatGPTRoute{code: 403, body: `{"error":{"code":"unsupported_country"}}`},
			wantStatus: StatusLocked, wantReason: "unsupported_region",
		},
		{
			name:       "session explicit isp block is locked",
			session:    chatGPTRoute{code: 403, body: `{"error":{"code":"disallowed_isp"}}`},
			wantStatus: StatusLocked, wantReason: "ip_blocked",
		},
		{
			name:       "session plain 403 is risk control not region lock",
			session:    chatGPTRoute{code: 403, body: `Forbidden`},
			wantStatus: StatusError, wantReason: "challenge", wantCategory: "challenge",
		},
		{
			name:       "foreign redirect with json body returns request error",
			session:    chatGPTRoute{code: 302, body: `{}`, headers: map[string]string{"Location": "https://example.invalid/session"}},
			home:       &chatGPTRoute{code: 200, body: chatGPTDocFallback},
			wantStatus: StatusError, wantReason: "session_foreign_redirect", wantCategory: "request_error",
		},
		{
			name:       "home foreign redirect returns request error",
			session:    chatGPTRoute{code: 404, body: `Not Found`},
			home:       &chatGPTRoute{code: 302, body: ``, headers: map[string]string{"Location": "https://example.invalid/"}},
			wantStatus: StatusError, wantReason: "session_foreign_redirect", wantCategory: "request_error",
		},
		{
			name:       "session relative redirect falls back to home document",
			session:    chatGPTRoute{code: 302, body: ``, headers: map[string]string{"Location": "/api/auth/login"}},
			wantStatus: StatusUnlocked, wantNote: "风控未验证", wantReason: "document_only",
		},
		{
			name:       "session cf-mitigated header with empty title 403 is risk control",
			session:    chatGPTRoute{code: 403, body: `<html></html>`, headers: map[string]string{"cf-mitigated": "challenge"}},
			wantStatus: StatusError, wantReason: "challenge", wantCategory: "challenge",
		},
		{
			name:       "home data-build shell passes as document_only",
			session:    chatGPTRoute{code: 404, body: `Not Found`},
			home:       &chatGPTRoute{code: 200, body: `<html data-build="prod-123"><head><title>ChatGPT: AI</title></head></html>`},
			wantStatus: StatusUnlocked, wantNote: "风控未验证", wantReason: "document_only",
		},
		{
			name:       "home cf-mitigated header overrides data-build html",
			session:    chatGPTRoute{code: 404, body: `Not Found`},
			home:       &chatGPTRoute{code: 200, body: `<html data-build="prod-123"><head><title>ChatGPT</title></head></html>`, headers: map[string]string{"cf-mitigated": "challenge"}},
			wantStatus: StatusError, wantReason: "challenge", wantCategory: "challenge",
		},
		{
			name:       "endpoint drift with chatgpt home document is risk unverified",
			session:    chatGPTRoute{code: 404, body: `Not Found`},
			wantStatus: StatusUnlocked, wantNote: "风控未验证", wantReason: "document_only",
		},
		{
			name:       "endpoint drift with challenged home is risk control",
			session:    chatGPTRoute{code: 404, body: `Not Found`},
			home:       &chatGPTRoute{code: 503, body: `<title>Just a moment...</title> cf_chl`},
			wantStatus: StatusError, wantReason: "challenge", wantCategory: "challenge",
		},
		{
			name:       "home rate limit overrides restriction marker",
			session:    chatGPTRoute{code: 404, body: `Not Found`},
			home:       &chatGPTRoute{code: 429, body: `unsupported_country`},
			wantStatus: StatusError, wantReason: "rate_limited", wantCategory: "challenge",
		},
		{
			name:       "transient upstream failure without home shell returns error",
			session:    chatGPTRoute{code: 502, body: `Bad Gateway`},
			home:       &chatGPTRoute{code: 200, body: chatGPTDocFallback},
			wantStatus: StatusError, wantReason: "session_unverified", wantCategory: "insufficient_evidence",
		},
		{
			name:       "transient upstream failure with valid home shell still unlocks",
			session:    chatGPTRoute{code: 502, body: `Bad Gateway`},
			wantStatus: StatusUnlocked, wantNote: "风控未验证", wantReason: "document_only",
		},
	}

	for _, tc := range cases {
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
			if got.Status != tc.wantStatus || got.Note != tc.wantNote || got.Reason != tc.wantReason {
				t.Fatalf("got status=%v note=%q reason=%q err=%v; want status=%v note=%q reason=%q",
					got.Status, got.Note, got.Reason, got.Err, tc.wantStatus, tc.wantNote, tc.wantReason)
			}
			if got.Region != "US" || got.RegionSource != "openai_compliance" {
				t.Fatalf("region provenance lost: %+v", got)
			}
			if tc.wantCategory != "" {
				if cat := normalizeUncertainReason(got); cat != tc.wantCategory {
					t.Fatalf("normalizeUncertainReason=%q, want %q (%+v)", cat, tc.wantCategory, got)
				}
			}
			cell := got.FormatCellWithRegion(false)
			switch {
			case tc.wantStatus == StatusLocked && cell != "×":
				t.Fatalf("locked cell=%q", cell)
			case tc.wantStatus == StatusError && cell != "-":
				t.Fatalf("uncertain cell=%q", cell)
			case tc.wantStatus == StatusUnlocked && cell != "√":
				t.Fatalf("unlocked cell=%q", cell)
			}
		})
	}
}

func TestChatGPTWebRegionStillGatesSession(t *testing.T) {
	cases := []struct {
		name       string
		compliance string
		traceCode  int
		trace      string
		wantStatus Status
		wantReason string
	}{
		{"conflict", `{"country":"US"}`, 200, "loc=JP\n", StatusError, "region_conflict"},
		{"compliance blocked country", `{"country":"RU"}`, 200, "loc=RU\n", StatusLocked, "unsupported_region"},
		{"trace-only blocked country inconclusive", `{"cookie_consent_required":false}`, 200, "loc=CN\n", StatusError, "static_region"},
		{"missing country even when session ok", `{}`, 200, "loc=US\n", StatusError, "missing_country"},
		{"compliance explicit country error", `{"error":"unsupported_country"}`, 200, "loc=HK\n", StatusLocked, "unsupported_region"},
		{"compliance 429", `Too Many Requests`, 200, "loc=US\n", StatusError, "rate_limited"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			routes := chatGPTOKRoutes()
			code := 200
			if tc.name == "compliance 429" {
				code = 429
			}
			routes["api.openai.com/compliance/cookie_requirements"] = chatGPTRoute{code: code, body: tc.compliance}
			routes["chatgpt.com/cdn-cgi/trace"] = chatGPTRoute{code: tc.traceCode, body: tc.trace}
			env, cleanup := newChatGPTRouteEnv(t, routes, nil, nil)
			defer cleanup()
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			got := detectChatGPTWeb(ctx, env)
			if got.Status != tc.wantStatus || got.Reason != tc.wantReason {
				t.Fatalf("got %+v; want status=%v reason=%q", got, tc.wantStatus, tc.wantReason)
			}
		})
	}
}

func TestChatGPTSharedProbesSingleflight(t *testing.T) {
	routes := chatGPTOKRoutes()
	routes["api.openai.com/compliance/cookie_requirements"] = chatGPTRoute{code: 200, body: `{"country":"TW"}`}
	routes["chatgpt.com/cdn-cgi/trace"] = chatGPTRoute{code: 200, body: "loc=TW\n"}
	keys := []string{
		"api.openai.com/compliance/cookie_requirements",
		"chatgpt.com/cdn-cgi/trace",
		"chatgpt.com/api/auth/session",
	}
	counts := make(map[string]*atomic.Int32, len(keys))
	for _, k := range keys {
		counts[k] = &atomic.Int32{}
	}
	env, cleanup := newChatGPTRouteEnv(t, routes, counts, nil)
	defer cleanup()

	detectors := []func(context.Context, *SharedEnv) Result{
		detectChatGPTWeb, detectChatGPTWeb, detectChatGPTWeb,
	}
	results := make([]Result, len(detectors))
	var wg sync.WaitGroup
	for i, fn := range detectors {
		wg.Add(1)
		go func(i int, fn func(context.Context, *SharedEnv) Result) {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			results[i] = fn(ctx, env)
		}(i, fn)
	}
	wg.Wait()
	for i, r := range results {
		if r.Status != StatusUnlocked || r.Region != "TW" {
			t.Fatalf("detector %d: %+v", i, r)
		}
	}
	for _, k := range keys {
		if n := counts[k].Load(); n != 1 {
			t.Fatalf("%s called %d times, want 1", k, n)
		}
	}
}

func TestChatGPTSharedProbesRetryAfterTransientFailure(t *testing.T) {
	routes := chatGPTOKRoutes()
	var complianceDials atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := strings.ToLower(r.Host) + r.URL.Path
		rt := routes[key]
		w.WriteHeader(rt.code)
		_, _ = io.WriteString(w, rt.body)
	}))
	defer srv.Close()
	dialReal := redirectToLocalServer(srv)
	tr := srv.Client().Transport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		// 首次访问合规接口时在拨号层返回连接重置：属于瞬时网络错误，不得缓存为永久结论。
		if strings.EqualFold(addr, "api.openai.com:443") && complianceDials.Add(1) == 1 {
			return nil, &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNRESET}
		}
		return dialReal(ctx, network, addr)
	}
	defer tr.CloseIdleConnections()
	env := &SharedEnv{BaseTransport: tr}

	first := detectChatGPTWeb(context.Background(), env)
	if first.Status != StatusError || first.Reason != "request_error" {
		t.Fatalf("first attempt should observe reset: %+v", first)
	}
	second := detectChatGPTWeb(context.Background(), env)
	if second.Status != StatusUnlocked || second.Note != "" || second.Reason != "session_ok" {
		t.Fatalf("second attempt should re-probe region and pass: %+v", second)
	}
	if complianceDials.Load() != 2 {
		t.Fatalf("compliance dials=%d, want 2 (no sticky failure cache)", complianceDials.Load())
	}
}

func TestChatGPTWebChallengeNotRetriedByDetectWithRetry(t *testing.T) {
	routes := chatGPTOKRoutes()
	routes["chatgpt.com/api/auth/session"] = chatGPTRoute{code: 403, body: `<title>Just a moment...</title> cf_chl`}
	var sessionCalls atomic.Int32
	env, cleanup := newChatGPTRouteEnv(t, routes, map[string]*atomic.Int32{
		"chatgpt.com/api/auth/session": &sessionCalls,
	}, nil)
	defer cleanup()
	def, _ := GetPlatform("chatgpt_web")
	originalDetect := def.Detect
	var detectCalls atomic.Int32
	def.Detect = func(ctx context.Context, detectEnv *SharedEnv) Result {
		detectCalls.Add(1)
		return originalDetect(ctx, detectEnv)
	}
	got := detectWithRetry(context.Background(), def, env, 2*time.Second, 2)
	if got.Status != StatusError || got.Reason != "challenge" || normalizeUncertainReason(got) != "challenge" {
		t.Fatalf("unexpected challenge result: %+v", got)
	}
	if n := detectCalls.Load(); n != 1 {
		t.Fatalf("challenge must not enter a second Detect attempt: calls=%d", n)
	}
	if n := sessionCalls.Load(); n != 1 {
		t.Fatalf("challenge must also make only one network request: calls=%d", n)
	}
}

func TestChatGPTTraceFailureKeepsTransientCause(t *testing.T) {
	routes := chatGPTOKRoutes()
	routes["api.openai.com/compliance/cookie_requirements"] = chatGPTRoute{code: 200, body: `{"cookie_consent_required":false}`}
	routes["chatgpt.com/cdn-cgi/trace"] = chatGPTRoute{code: 200, body: "loc=JP\n"}
	var failTrace atomic.Bool
	failTrace.Store(true)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/cdn-cgi/trace" && failTrace.CompareAndSwap(true, false) {
			if hj, ok := w.(http.Hijacker); ok {
				conn, bufrw, err := hj.Hijack()
				if err == nil {
					// 读掉请求后写声明 10 字节但实际只有 7 字节的截断响应再断开，
					// 触发 io.ErrUnexpectedEOF（区别于 net/http 对零写入断连的自动重试）。
					_ = conn.SetDeadline(time.Now().Add(time.Second))
					_, _ = bufrw.WriteString("HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nloc=JP\n")
					_ = bufrw.Flush()
					_ = conn.Close()
					return
				}
			}
		}
		rt := routes[strings.ToLower(r.Host)+r.URL.Path]
		w.WriteHeader(rt.code)
		_, _ = io.WriteString(w, rt.body)
	}))
	defer srv.Close()
	tr := srv.Client().Transport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	tr.DialContext = redirectToLocalServer(srv)
	defer tr.CloseIdleConnections()
	env := &SharedEnv{BaseTransport: tr}

	first := detectChatGPTWeb(context.Background(), env)
	if first.Status != StatusError || first.Reason != "request_error" {
		t.Fatalf("truncated trace response must surface request_error: %+v", first)
	}
	if cat := normalizeUncertainReason(first); cat != "request_error" {
		t.Fatalf("trace transport failure must stay request_error: cat=%q (%+v)", cat, first)
	}
	if !isTransientNetError(first.Err) {
		t.Fatalf("truncated trace body should be retryable: %v", first.Err)
	}
	second := detectChatGPTWeb(context.Background(), env)
	if second.Status != StatusUnlocked || second.Region != "JP" || second.Reason != "session_ok" {
		t.Fatalf("second attempt should recover JP: %+v", second)
	}
}

func TestChatGPTTraceUnknownPlaceholderNotRegion(t *testing.T) {
	routes := chatGPTOKRoutes()
	routes["api.openai.com/compliance/cookie_requirements"] = chatGPTRoute{code: 200, body: `{"cookie_consent_required":false}`}
	routes["chatgpt.com/cdn-cgi/trace"] = chatGPTRoute{code: 200, body: "loc=XX\n"}
	env, cleanup := newChatGPTRouteEnv(t, routes, nil, nil)
	defer cleanup()
	got := detectChatGPTWeb(context.Background(), env)
	if got.Status != StatusError || got.Reason != "missing_country" || got.Region == "XX" {
		t.Fatalf("Cloudflare XX placeholder must not unlock: %+v", got)
	}
}

func TestChatGPTComplianceCFMitigatedOverridesBlockText(t *testing.T) {
	routes := chatGPTOKRoutes()
	routes["api.openai.com/compliance/cookie_requirements"] = chatGPTRoute{
		code:    http.StatusForbidden,
		body:    `unsupported_country`,
		headers: map[string]string{"cf-mitigated": "challenge"},
	}
	env, cleanup := newChatGPTRouteEnv(t, routes, nil, nil)
	defer cleanup()
	got := detectChatGPTWeb(context.Background(), env)
	if got.Status != StatusError || got.Reason != "challenge_or_forbidden" {
		t.Fatalf("cf-mitigated compliance must stay challenge_or_forbidden: %+v", got)
	}
}

func TestChatGPTSessionTimeoutReturnsError(t *testing.T) {
	routes := chatGPTOKRoutes()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := strings.ToLower(r.Host) + r.URL.Path
		if key == "chatgpt.com/api/auth/session" {
			select {
			case <-time.After(500 * time.Millisecond):
			case <-r.Context().Done():
				return
			}
		}
		rt, ok := routes[key]
		if !ok {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.WriteHeader(rt.code)
		_, _ = io.WriteString(w, rt.body)
	}))
	defer srv.Close()
	tr := srv.Client().Transport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	tr.DialContext = redirectToLocalServer(srv)
	defer tr.CloseIdleConnections()
	env := &SharedEnv{BaseTransport: tr}

	// Pre-populate valid region so only session times out.
	if reg := env.assessChatGPTRegion(context.Background()); reg.err != nil || reg.region != "US" {
		t.Fatalf("unexpected region setup: %+v", reg)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 120*time.Millisecond)
	defer cancel()
	got := detectChatGPTWeb(ctx, env)
	if got.Status != StatusError || got.Reason != "session_timeout" || normalizeUncertainReason(got) != "timeout" || got.FormatCellWithRegion(true) != "-" {
		t.Fatalf("session timeout must return StatusError '-': %+v cat=%q cell=%q", got, normalizeUncertainReason(got), got.FormatCellWithRegion(true))
	}
}
