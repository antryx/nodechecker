package parser

import (
	"context"
	"github.com/antryx/nodechecker/internal/config"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

func TestReviewInvalidProxySlotAndSecret(t *testing.T) {
	input := `proxies:
  - {name: first, type: ss, server: example.com, port: 1234, cipher: aes-128-gcm, password: a}
  - malformed
  - {name: last, type: ss, server: example.com, port: 1234, cipher: aes-128-gcm, password: a}`
	entries, e := ParseContentOrderPreserving([]byte(input), "", false, nil)
	if e != nil || len(entries) != 3 {
		t.Fatalf("entries %d error %v", len(entries), e)
	}
	if entries[0].Name != "first" || entries[1].ParseError == "" || entries[2].Name != "last" {
		t.Fatalf("wrong order or missing error %+v", entries)
	}
	entries, e = ParseContentOrderPreserving([]byte("vless://fake-secret-for-test@invalid"), "", false, nil)
	if e != nil || len(entries) != 1 || entries[0].ParseError == "" || strings.Contains(entries[0].Name, "fake-secret") {
		t.Fatalf("unsafe broken entry %+v %v", entries, e)
	}
}
func TestReviewBatchNoDuplicationAndOrder(t *testing.T) {
	links := []string{"http://user:pass@127.0.0.1:1234#first", "socks5://user:pass@127.0.0.1:1234#second", "vless://secret-invalid"}
	maps, _ := ParseProxyLinksAndConvert(links, "")
	entries := mapsToEntries(maps, "")
	if len(entries) != 3 {
		t.Fatalf("got %d", len(entries))
	}
	if entries[0].Name != "first" || entries[1].Name != "second" || entries[2].ParseError == "" {
		t.Fatalf("wrong order or no error: %+v", entries)
	}
}
func TestProviderPolicyVsExplicitSubscription(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("hello")) }))
	defer srv.Close()
	if got, e := fetchWithUA(srv.URL, "test", 2, ""); e != nil || string(got) != "hello" {
		t.Fatalf("explicit local blocked: %q %v", got, e)
	}
	if _, e := fetchProvider(srv.URL, config.InputsConfig{SubTimeoutSec: 2}); e == nil {
		t.Fatal("local provider allowed")
	}
	if _, e := fetchProvider("https://example.com/", config.InputsConfig{SubProxy: srv.URL}); e == nil {
		t.Fatal("unverifiable upstream proxy allowed")
	}
	if _, e := fetchWithUA("file:///etc/passwd", "test", 2, ""); e == nil {
		t.Fatal("unsupported protocol")
	}
	for _, s := range []string{"127.0.0.1", "10.1.1.1", "169.254.169.254", "100.64.0.1", "::1", "fc00::1", "fe80::1"} {
		if isPublicProviderIP(netip.MustParseAddr(s)) {
			t.Fatalf("nonpublic allowed %s", s)
		}
	}
	if _, e := dialPublicProvider(context.Background(), "tcp", "127.0.0.1:12345"); e == nil {
		t.Fatal("loopback dial")
	}
}
