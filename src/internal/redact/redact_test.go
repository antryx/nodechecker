package redact

import (
	"strings"
	"testing"
)

func TestTextSecrets(t *testing.T) {
	in := "Get https://alice:secret@example.com/private?token=abc&x=y#frag and password=hello"
	got := Text(in)
	for _, secret := range []string{"alice", "secret@example", "private", "abc", "frag", "hello"} {
		if strings.Contains(got, secret) {
			t.Errorf("leaked %q: %s", secret, got)
		}
	}
	if !strings.Contains(got, "example.com") {
		t.Errorf("missing host: %s", got)
	}
}
func TestProxyURLsAndStructuredSecrets(t *testing.T) {
	for _, in := range []string{"vmess://ZHVtbXlzZWNyZXQ", "ss://Y2lwaGVyOnBhc3N3b3Jk", `{"password":"dummysecret"}`, "Authorization: Bearer dummysecret"} {
		got := Text(in)
		for _, bad := range []string{"ZHVtbXlzZWNyZXQ", "Y2lwaGVyOnBhc3N3b3Jk", "dummysecret"} {
			if strings.Contains(got, bad) {
				t.Fatalf("secret leaked: %s", got)
			}
		}
	}
}

func TestKnownSubscriptionSecretsInDiagnosticText(t *testing.T) {
	defer SetSubscriptionSecrets(nil)
	SetSubscriptionSecrets([]string{"https://example.com/sub/abcdefghijklmnopqr?token=FAKEsecret928375&other=hello%2Bworld123"})
	for _, secret := range []string{"FAKEsecret928375", "abcdefghijklmnopqr", "hello+world123", "hello%2Bworld123"} {
		if got := Text("diagnostic credential " + secret); strings.Contains(got, secret) {
			t.Errorf("known secret not masked: %q", got)
		}
	}
	if got := Text("ordinary diagnostic"); got != "ordinary diagnostic" {
		t.Errorf("unexpected change %q", got)
	}
}

func TestQuotedStructuredAndAuthToken(t *testing.T) {
	for _, input := range []string{`{"password": "alpha beta"}`, `password: 'alpha beta'`, `auth_token=alphaBeta123`, `{"password":"alpha\" beta"}`} {
		got := Text(input)
		if strings.Contains(got, "alpha") || strings.Contains(got, "beta") || strings.Contains(got, "Beta") {
			t.Errorf("credential leaked from %q: %q", input, got)
		}
	}
}

func TestProxyPasswordRegistered(t *testing.T) {
	defer SetSubscriptionSecrets(nil)
	SetSubscriptionSecrets([]string{"http://user:ProxyPassword123@proxy.example:8080"})
	if got := Text("proxy error ProxyPassword123"); strings.Contains(got, "ProxyPassword123") {
		t.Fatalf("proxy password leaked: %s", got)
	}
}

func TestDNSURLPreservedWhenBare(t *testing.T) {
	for _, bare := range []string{"udp://223.5.5.5:53", "tcp://1.1.1.1:53", "tls://dns.example.com:853", "quic://dns.example.com:853"} {
		if got := URL(bare); got != bare {
			t.Errorf("URL(%q) = %q, want %q", bare, got, bare)
		}
	}
	for _, sensitive := range []string{
		"udp://user:pass@223.5.5.5:53",
		"tcp://1.1.1.1:53/secret?token=abc",
		"tls://dns.example.com:853#frag",
		"vless://secret@example.com:443",
	} {
		got := URL(sensitive)
		if !strings.Contains(got, "[链接已隐藏]") {
			t.Errorf("URL(%q) = %q, expected redacted", sensitive, got)
		}
	}
}
