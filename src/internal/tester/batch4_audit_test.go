package tester

import (
	"errors"
	"testing"
)

func TestBatch4ClassifyAuthErrorsAndSkipRetry(t *testing.T) {
	runner := &Runner{}
	cases := []string{
		"Application error 0x2 (remote): auth error",
		"hysteria2 auth failed",
		"proxy auth_error from upstream",
		"HTTP 407 Proxy Authentication Required",
		"unexpected status 407",
		"407 proxy error",
	}
	for _, raw := range cases {
		_, classified := classifyRequestError(errors.New(raw))
		if classified != "认证失败（密码 / UUID 错误）" {
			t.Errorf("classifyRequestError(%q) = %q, want 认证失败（密码 / UUID 错误）", raw, classified)
		}
		rep := NodeReport{FailureKind: "network", ErrorMsg: classified}
		if !isNonRetryableDeadError(rep) {
			t.Errorf("expected isNonRetryableDeadError=true for %q", raw)
		}
		if !runner.shouldSkipFallbackProbe("hysteria", "example.com:443", classified) {
			t.Errorf("expected shouldSkipFallbackProbe=true for %q", raw)
		}
	}

	// Ensure unrelated numeric strings containing 407 do not misclassify as auth failures.
	if _, got := classifyRequestError(errors.New("dial tcp 198.51.100.1:14070: connection reset by peer")); got == "认证失败（密码 / UUID 错误）" {
		t.Errorf("port 14070 falsely classified as auth error: %q", got)
	}
}
