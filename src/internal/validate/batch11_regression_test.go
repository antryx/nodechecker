package validate

import (
	"testing"

	"github.com/antryx/nodechecker/internal/config"
)

func TestBatch11InvalidHTTPPorts(t *testing.T) {
	for _, raw := range []string{"https://example.com:0/x", "https://example.com:65536/x", "http://example.com:999999/x"} {
		if validHTTPURL(raw) {
			t.Errorf("invalid URL accepted: %q", raw)
		}
	}
	for _, raw := range []string{"https://example.com/x", "https://example.com:65535/x", "http://[::1]:8080/x"} {
		if !validHTTPURL(raw) {
			t.Errorf("valid URL rejected: %q", raw)
		}
	}
}

func TestBatch11InvalidSubscriptionAuthority(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Inputs.Subscriptions = []string{"https://:443/sub", "https://example.com:65536/sub"}
	res := &Result{}
	checkInputs(res, cfg)
	for _, field := range []string{"inputs.subscriptions[0]", "inputs.subscriptions[1]"} {
		found := false
		for _, issue := range res.Issues {
			if issue.Field == field && issue.Level == LevelError {
				found = true
			}
		}
		if !found {
			t.Errorf("missing error for %s: %+v", field, res.Issues)
		}
	}
}

func TestBatch11MalformedEncryptedDNS(t *testing.T) {
	for _, raw := range []string{"https://", "tls://", "quic://dns.example:65536"} {
		if looksLikeDoH(raw) {
			t.Errorf("malformed DNS URL accepted: %q", raw)
		}
	}
	for _, raw := range []string{"https://dns.example/dns-query", "tls://dns.example:853", "quic://[::1]:853"} {
		if !looksLikeDoH(raw) {
			t.Errorf("valid DNS URL rejected: %q", raw)
		}
	}
}
