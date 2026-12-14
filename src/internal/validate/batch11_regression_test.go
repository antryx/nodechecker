package validate

import (
	"strings"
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

func TestBatch11NormalizedNegativeValuesReportedWithOverrides(t *testing.T) {
	path := writeTemp(t, "network:\n  concurrent: -5\n  node_timeout_sec: -1\nspeedtest:\n  streams: -2\n")
	res := ConfigWith(path, func(cfg *config.Config) {
		cfg.Network.Concurrent = 9
	})
	for _, field := range []string{"network.concurrent", "network.node_timeout_sec", "speedtest.streams"} {
		found := false
		for _, issue := range res.Issues {
			if issue.Field == field && issue.Level == LevelWarn && strings.Contains(issue.Problem, "负") {
				found = true
				if field == "network.concurrent" && !strings.Contains(issue.Problem, "9") {
					t.Errorf("override not reflected: %+v", issue)
				}
			}
		}
		if !found {
			t.Errorf("missing normalization warning for %s: %+v", field, res.Issues)
		}
	}
}
