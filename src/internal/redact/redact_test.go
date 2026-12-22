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

func TestTextPreservesSurroundingBracketsAndIsIdempotent(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "bracketed http url",
			in:   "订阅 [https://example.com/sub?token=secret123] 拉取失败",
			want: "订阅 [https://example.com/[已隐藏]] 拉取失败",
		},
		{
			name: "already redacted bracketed url",
			in:   "订阅 [https://example.com/[已隐藏]] 拉取失败",
			want: "订阅 [https://example.com/[已隐藏]] 拉取失败",
		},
		{
			name: "bracketed ipv6 url keeps host brackets and hides secret",
			in:   "订阅 [https://[2001:db8::1]:8443/sub?token=secret123] 拉取失败",
			want: "订阅 [https://[2001:db8::1]:8443/[已隐藏]] 拉取失败",
		},
		{
			name: "nested bracket in path stays redacted while closing wrapper preserved",
			in:   "订阅 [https://example.com/a[1]?token=secret123] 拉取失败",
			want: "订阅 [https://example.com/[已隐藏]] 拉取失败",
		},
		{
			name: "double closing brackets outside url",
			in:   "wrap [[https://example.com/p]] done",
			want: "wrap [[https://example.com/[已隐藏]]] done",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := Text(tc.in)
			if got != tc.want {
				t.Fatalf("Text(%q) = %q, want %q", tc.in, got, tc.want)
			}
			if again := Text(got); again != tc.want {
				t.Fatalf("Text(Text(%q)) = %q, want %q", tc.in, again, tc.want)
			}
		})
	}
}

func TestCredentialVariantsAndBareUUIDs(t *testing.T) {
	for _, input := range []string{
		`api-key=API_FAKE_VALUE`, `client_secret=CLIENT_FAKE_VALUE`, `private_key=PRIVATE_FAKE_VALUE`,
		`{"refresh_token":"REFRESH_FAKE_VALUE"}`, `session-id=SESSION_FAKE_VALUE`,
		`Bearer BEARER_FAKE_VALUE`, `user:BARE_FAKE_VALUE@example.com`,
		`node 123e4567-e89b-12d3-a456-426614174000`,
	} {
		got := Text(input)
		if strings.Contains(got, "FAKE") || strings.Contains(got, "123e4567") {
			t.Fatalf("credential leaked from %q: %q", input, got)
		}
	}
	for _, input := range []string{"1.2.3.4:443", "[2001:db8::1]:443", "vless", "香港节点 01"} {
		if got := Text(input); got != input {
			t.Fatalf("ordinary node data changed: %q -> %q", input, got)
		}
	}
}

func TestPrivateKeysFlagsAndBareUserHost(t *testing.T) {
	for _, input := range []string{
		"-----BEGIN PRIVATE KEY-----\nFAKE_PRIVATE_BLOCK_1234567890\n-----END PRIVATE KEY-----",
		"-----BEGIN OPENSSH PRIVATE KEY-----\nFAKE_PRIVATE_BLOCK_1234567890\n-----END OPENSSH PRIVATE KEY-----",
		"-----BEGIN RSA PRIVATE KEY-----\nFAKE_PRIVATE_BLOCK_1234567890",
		"--api-key FAKE_FLAG_VALUE", "private key: FAKE_SPACED_VALUE", "FAKE_USER@node.example:443",
	} {
		got := Text(input)
		if strings.Contains(got, "FAKE") {
			t.Fatalf("credential leaked from %q: %q", input, got)
		}
		if strings.Contains(input, "node.example") && !strings.Contains(got, "node.example:443") {
			t.Fatalf("ordinary endpoint lost: %q", got)
		}
	}
	if got := Text("普通节点名@example.com"); got != "普通节点名@example.com" {
		t.Fatalf("ordinary node name changed: %q", got)
	}
}

func TestSetSubscriptionSecretsTrimsAndHandlesEmbeddedScheme(t *testing.T) {
	secret1 := "FAKEtrimSecret12345"
	secret2 := "FAKEembedSecret6789"
	SetSubscriptionSecrets([]string{
		"  https://example.com/sub?token=" + secret1 + "  ",
		"example.com/sub?next=https://other.example&token=" + secret2,
	})
	defer SetSubscriptionSecrets(nil)
	got := Text("err " + secret1 + " / " + secret2)
	if strings.Contains(got, secret1) || strings.Contains(got, secret2) {
		t.Fatalf("secret leaked: %q", got)
	}
}
