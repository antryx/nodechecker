package parser

import (
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/antryx/nodechecker/internal/config"
)

func TestBatch3ExtractURIFragmentNamePreservesHashes(t *testing.T) {
	cases := []struct {
		link string
		want string
	}{
		{"vless://uuid@example.com:443?security=tls#HK #01", "HK #01"},
		{"ss://abc@example.com:443#US%20%2302%20%7C%20VIP", "US #02 | VIP"},
		{"vmess://eyJwcw==", ""},
		{"vless://uuid@example.com:443#", ""},
	}
	for _, tc := range cases {
		if got := extractURIFragmentName(tc.link); got != tc.want {
			t.Errorf("extractURIFragmentName(%q) = %q, want %q", tc.link, got, tc.want)
		}
	}
}

func TestBatch3NonRetryableSubErrors(t *testing.T) {
	nonRetry := []error{
		&net.DNSError{Err: "no such host", Name: "missing.invalid", IsNotFound: true},
		errors.New("订阅地址 example.com 解析到内网/保留地址 127.0.0.1，已拒绝拉取"),
		errors.New("provider 地址含非公网 IP，已拒绝"),
		errors.New("自动展开 provider 不支持前置代理"),
		errors.New("订阅重定向禁止从 HTTPS 降级到 HTTP"),
		errors.New("HTTP 状态码 404"),
		errors.New("HTTP 状态码 410"),
		errors.New("仅支持 HTTP(S) 订阅地址"),
	}
	for _, err := range nonRetry {
		if !isNonRetryableSubError(err) {
			t.Errorf("expected non-retryable for %v", err)
		}
	}

	retry := []error{
		&net.DNSError{Err: "i/o timeout", Name: "slow.invalid", IsTimeout: true},
		&net.DNSError{Err: "server misbehaving", Name: "flaky.invalid", IsTemporary: true},
		errors.New("HTTP 状态码 401"),
		errors.New("HTTP 状态码 403"),
		errors.New("HTTP 状态码 429"),
		errors.New("HTTP 状态码 500"),
	}
	for _, err := range retry {
		if isNonRetryableSubError(err) {
			t.Errorf("expected retryable for %v", err)
		}
	}
}

func TestBatch3RemoteURLSHA256DedupContinuesAfterABARepeat(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := hits.Add(1)
		w.WriteHeader(http.StatusOK)
		switch n {
		case 1:
			_, _ = w.Write([]byte("not-a-valid-node-A"))
		case 2:
			_, _ = w.Write([]byte("not-a-valid-node-B"))
		default:
			_, _ = w.Write([]byte("not-a-valid-node-A"))
		}
	}))
	defer srv.Close()

	cfg := config.InputsConfig{
		SubUserAgent:      "ua-1",
		SubTimeoutSec:     5,
		AllowPrivateHosts: true,
	}
	_, err := loadFromRemoteURLStatus(srv.URL+"/sub", cfg, nil, nil)
	if err == nil {
		t.Fatal("expected parse error for invalid subscription bodies")
	}
	// A duplicate body skips only that body's parse; it must not prevent the
	// remaining Chrome candidate or the flag=meta fallback from being tried.
	// ua-1 (A), DefaultSubUserAgent (B), v2rayN (A), Chrome (A), meta (A).
	if got := hits.Load(); got != 5 {
		t.Fatalf("expected 5 HTTP hits after continuing past duplicate bodies, got %d", got)
	}
}

func TestBatch3ReadLocalFileLimited(t *testing.T) {
	dir := t.TempDir()
	okFile := filepath.Join(dir, "ok.txt")
	if err := os.WriteFile(okFile, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := readLocalFileLimited(okFile, 10)
	if err != nil || string(got) != "hello" {
		t.Fatalf("readLocalFileLimited(ok) = %q, %v", got, err)
	}
	if _, err := readLocalFileLimited(okFile, 4); err == nil {
		t.Fatal("expected size limit error")
	}
	if _, err := readLocalFileLimited(dir, 1024); err == nil {
		t.Fatal("expected non-regular file error for directory")
	}
}

func TestBatch3ParseSourcesRedactsSubscriptionWarnings(t *testing.T) {
	const secret = "SUPER_SECRET_SUB_TOKEN_98765"
	cfg := config.InputsConfig{
		Subscriptions: []string{"http://169.254.169.254/api/sub?token=" + secret},
		SubTimeoutSec: 3,
	}
	groups, warns := ParseSources(cfg)
	if len(groups) != 1 || groups[0].Err == "" {
		t.Fatalf("expected failing subscription group, got %+v", groups)
	}
	if strings.Contains(groups[0].Err, secret) {
		t.Fatalf("group error leaked secret token: %s", groups[0].Err)
	}
	if len(warns) == 0 {
		t.Fatal("expected warning for failed subscription")
	}
	for _, w := range warns {
		if strings.Contains(w, secret) {
			t.Fatalf("warning leaked secret token: %s", w)
		}
	}
}
