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
