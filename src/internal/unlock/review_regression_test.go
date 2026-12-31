package unlock

import (
	"context"
	"crypto/tls"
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

func TestAuditDetectorPanicIsContained(t *testing.T) {
	def := PlatformDef{Detect: func(context.Context, *SharedEnv) Result { panic("test panic") }}
	got := detectSafely(context.Background(), def, nil, time.Second, 0)
	if got.Status != StatusError || got.Err == nil {
		t.Fatalf("panic reported as %+v", got)
	}
}
