package tester

import (
	"errors"
	"net/url"
	"testing"
)

// TestClassifyRequestErrorReturnsStableReason 锁住「分类与文案由同一次判断产出」：
// 每个分支必须同时给出正确的枚举与文案，展示方据此归类，不再依赖文案子串。
func TestClassifyRequestErrorReturnsStableReason(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want FailureReason
	}{
		{"nil", nil, ReasonNone},
		{"timeout", errors.New("i/o timeout"), ReasonTimeout},
		{"deadline", errors.New("context deadline exceeded"), ReasonTimeout},
		{"refused", errors.New("dial tcp 1.2.3.4:443: connect: connection refused"), ReasonRefused},
		{"reset", errors.New("read: connection reset by peer"), ReasonReset},
		{"dns", errors.New("dns resolve failed: couldn't find ip"), ReasonDNS},
		{"tls", errors.New("tls: failed to verify certificate: x509: certificate signed by unknown authority"), ReasonTLS},
		{"quic", errors.New("quic: no recent network activity"), ReasonQUIC},
		{"closed", errors.New("unexpected EOF"), ReasonClosed},
		{"auth407", errors.New("proxy CONNECT aborted: 407 Proxy Authentication Required"), ReasonAuth},
		{"other", errors.New("some unrelated failure"), ReasonOther},
		{
			"url_error_unwrapped",
			&url.Error{Op: "Get", URL: "https://cp.cloudflare.com/generate_204", Err: errors.New("dns resolve failed")},
			ReasonDNS,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, msg := classifyRequestError(tc.err)
			if got != tc.want {
				t.Fatalf("reason = %d, want %d (msg=%q)", got, tc.want, msg)
			}
			if tc.err == nil && msg != "" {
				t.Fatalf("nil error must classify to empty message, got %q", msg)
			}
			if tc.err != nil && msg == "" {
				t.Fatalf("non-nil error must carry a message")
			}
		})
	}
}
