package unlock

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func localEnv(t *testing.T, status int, body string) (*SharedEnv, func()) {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(status); _, _ = w.Write([]byte(body)) }))
	tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", srv.Listener.Addr().String())
	}}
	return &SharedEnv{LandingCountry: "US", BaseTransport: tr}, func() { tr.CloseIdleConnections(); srv.Close() }
}

func TestNetflixLateErrorAndTruncation(t *testing.T) {
	cases := []struct {
		name                  string
		first, second         string
		status                int
		want                  Status
		note                  string
		firstCode, secondCode string
	}{
		{"late non-original error and available second", strings.Repeat("x", 377107) + "Oh no!", netflixTestTitleHTML("__ID__"), 200, StatusUnlocked, "", "oh_no", "ok_meta"},
		{"late errors on both", strings.Repeat("x", 377107) + "Oh no!", strings.Repeat("x", 400000) + "Oh no!", 200, StatusError, "", "oh_no", "oh_no"},
		{"truncated unknown", strings.Repeat("x", maxNetflixBody+1), "unknown", 200, StatusError, "", "truncated", "no_og"},
		{"empty body unknown", "", "unknown", 200, StatusError, "", "empty", "no_og"},
		{"http 429 unknown", "rate limited", netflixTestTitleHTML("__ID__"), 429, StatusError, "", "rate_limited", "rate_limited"},
		{"normal available", netflixTestTitleHTML("__ID__"), netflixTestTitleHTML("__ID__"), 200, StatusUnlocked, "", "ok_meta", "ok_meta"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				id := strings.TrimPrefix(r.URL.Path, "/title/")
				tpl := tc.second
				if id == "70143836" {
					tpl = tc.first
				}
				_, _ = io.WriteString(w, strings.ReplaceAll(tpl, "__ID__", id))
			}))
			defer srv.Close()
			tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "tcp", srv.Listener.Addr().String())
			}}
			defer tr.CloseIdleConnections()
			env := &SharedEnv{BaseTransport: tr}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			r := detectNetflix(ctx, env)
			if r.Status != tc.want || r.Note != tc.note {
				t.Fatalf("got %+v; want status %v note %q", r, tc.want, tc.note)
			}
			for _, probeCase := range []struct {
				id   string
				want string
			}{{"70143836", tc.firstCode}, {"81040344", tc.secondCode}} {
				p := probeNetflixTitle(context.Background(), env.NewClient(3), netflixTitleSpec{id: probeCase.id, kind: netflixLicensedTitle})
				if p.code != probeCase.want {
					t.Fatalf("title %s code=%q status=%d err=%v, want %q", probeCase.id, p.code, p.status, p.err, probeCase.want)
				}
			}
		})
	}
}

func TestClaudeChallengeUnknownAndBlocked(t *testing.T) {
	cases := []struct {
		name string
		code int
		body string
		want Status
	}{
		{"challenge forbidden", 403, "Just a moment... cf_chl", StatusError},
		{"challenge success code", 200, "Just a moment... cf_chl", StatusError},
		{"ambiguous forbidden", 403, "forbidden", StatusError},
		{"limited region", 200, "app-unavailable-in-region", StatusLocked},
		{"normal", 200, "<title>Claude</title><form>Sign in</form>", StatusUnlocked},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e, close := localEnv(t, tc.code, tc.body)
			defer close()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			r := detectClaude(ctx, e)
			if r.Status != tc.want {
				t.Fatalf("got %+v want %v", r, tc.want)
			}
			if tc.name == "challenge forbidden" && r.Reason != "challenge" {
				t.Fatalf("challenge reason missing: %+v", r)
			}
			if tc.name == "normal" && !strings.Contains(r.Evidence, "未验证登录和对话") {
				t.Fatalf("Claude evidence scope missing: %+v", r)
			}
		})
	}
}

func TestChatGPTWebRequiresRestrictionEvidence(t *testing.T) {
	for _, tc := range []struct {
		name string
		code int
		body string
		want Status
	}{
		{"ambiguous 403", 403, "verification required", StatusError},
		{"challenge 403", 403, "Just a moment... cf_chl", StatusError},
		{"generic denial", 403, "request is not allowed", StatusError},
		{"explicit country block", 403, `{"error":"unsupported_country"}`, StatusLocked},
		{"rate limit", 429, "too many requests", StatusError},
		{"normal response", 200, `{"country":"US"}`, StatusUnlocked},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, close := localEnv(t, tc.code, tc.body)
			defer close()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if r := detectChatGPTWeb(ctx, e); r.Status != tc.want {
				t.Fatalf("got %+v want %v", r, tc.want)
			}
		})
	}
}

// TestCustomRedirectClientsRespectContextTimeout 校验自定义重定向客户端只受 ctx 时限，不设内部总超时：
// 先用 50ms 短 ctx 验证会立刻放弃，再用 13s ctx 验证 10.5s 的响应不会被先前的 10s 硬上限截断。
func TestCustomRedirectClientsRespectContextTimeout(t *testing.T) {
	t.Run("Gemini", func(t *testing.T) {
		t.Parallel()
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-time.After(10500 * time.Millisecond):
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"code":-404,"message":"啥都木有"}`)
			case <-r.Context().Done():
			}
		}))
		defer srv.Close()
		tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", srv.Listener.Addr().String())
		}}
		defer tr.CloseIdleConnections()
		env := &SharedEnv{BaseTransport: tr}

		short, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
		start := time.Now()
		r := detectGemini(short, env)
		cancel()
		if r.Status != StatusError || time.Since(start) > 2*time.Second {
			t.Fatalf("short context not respected: %+v", r)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 13*time.Second)
		defer cancel()
		start = time.Now()
		_ = detectGemini(ctx, env)
		elapsed := time.Since(start)
		if elapsed < 10200*time.Millisecond || elapsed >= 13*time.Second {
			t.Fatalf("10s hard limit or context not respected: %v", elapsed)
		}
	})
}
func TestAuditAmbiguousHTTPStatusIsNotLocked(t *testing.T) {
	for _, detect := range []func(context.Context, *SharedEnv) Result{
		detectNetflix, detectDisney,
	} {
		env, close := localEnv(t, 429, "rate limited")
		got := detect(context.Background(), env)
		close()
		if got.Status != StatusError {
			t.Fatalf("429 reported as %+v", got)
		}
	}
}

func TestAuditDetectorPanicIsContained(t *testing.T) {
	def := PlatformDef{Detect: func(context.Context, *SharedEnv) Result { panic("test panic") }}
	got := detectSafely(context.Background(), def, nil, time.Second, 0)
	if got.Status != StatusError || got.Err == nil {
		t.Fatalf("panic reported as %+v", got)
	}
}
