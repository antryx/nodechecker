package parser

import (
	"net/url"
	"strings"
	"testing"
)

func TestFixedBaselineH06FirefoxUserAgentIsNotSplitAtRV(t *testing.T) {
	firefox := "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:109.0) Gecko/20100101 Firefox/115.0"
	raw := "Host:example.com; User-Agent:" + firefox + "; X-Test:a;b"
	parsed, ok := parseHeadersValue(raw).(map[string]any)
	if !ok {
		t.Fatalf("headers were not parsed: %#v", parsed)
	}
	if got := parsed["User-Agent"]; got != firefox {
		t.Fatalf("Firefox UA was truncated or corrupted: got %q want %q (all headers: %#v)", got, firefox, parsed)
	}
	if _, exists := parsed["rv"]; exists {
		t.Fatalf("Firefox rv token became a pseudo header: %#v", parsed)
	}
	if got := parsed["X-Test"]; got != "a;b" {
		t.Fatalf("later custom header was not preserved: %#v", parsed)
	}
}

func TestFixedBaselineUser04StructuredECHResolverIsExplicit(t *testing.T) {
	for _, key := range []string{"doh-url", "doh_url", "resolver"} {
		raw := "proxies:\n  - name: structured\n    type: vless\n    server: example.com\n    port: 443\n    ech-opts:\n      enable: true\n      " + key + ": \"https://dns.google/dns-query\"\n"
		entries, err := ParseContentOrderPreserving([]byte(raw), "structured", false, nil)
		if err != nil || len(entries) != 1 || entries[0].ParseError == "" || entries[0].RawConfig != nil {
			t.Fatalf("structured resolver %q was not rejected with a retained row: entries=%+v err=%v", key, entries, err)
		}
	}

	// XHTTP extra/downloadSettings is another structured route to ech-opts.
	xhttp := map[string]any{}
	applyXhttpExtraMap(xhttp, map[string]any{
		"downloadSettings": map[string]any{
			"echOpts": map[string]any{"enable": true, "doh-url": "https://dns.google/dns-query"},
		},
	})
	node := map[string]any{
		"type": "vless", "name": "nested", "server": "example.com", "port": 443,
		"xhttp-opts": xhttp,
	}
	entries := mapsToEntries([]map[string]any{node}, "nested")
	if len(entries) != 1 || entries[0].ParseError == "" || entries[0].RawConfig != nil {
		t.Fatalf("nested XHTTP resolver was not rejected with a retained row: %+v", entries)
	}

	static := "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
	node = map[string]any{
		"type": "vless", "name": "supported", "server": "example.com", "port": 443,
		"ech-opts": map[string]any{"enable": true, "config": static, "query-server-name": "example.com"},
	}
	entries = mapsToEntries([]map[string]any{node}, "supported")
	if len(entries) != 1 || entries[0].ParseError != "" || entries[0].RawConfig == nil {
		t.Fatalf("supported structured ECH options were rejected: %+v", entries)
	}
}

func TestFixedBaselineUser04UnsupportedECHResolverIsExplicit(t *testing.T) {
	cases := []struct {
		name string
		raw  string
	}{
		{name: "domain and DoH", raw: "www.example.com+https://dns.google/dns-query"},
		{name: "pure DoH", raw: "https://dns.google/dns-query"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if opts, _ := parseECHParamChecked(tc.raw); opts != nil {
				t.Fatalf("unsupported resolver was silently converted: %#v", opts)
			}
			if _, err := parseECHParamChecked(tc.raw); err == nil || !strings.Contains(err.Error(), "Unsupported format") {
				t.Fatalf("expected explicit unsupported-format error, got %v", err)
			}

			uri := "vless://11111111-1111-1111-1111-111111111111@example.com:443?security=tls&encryption=none&type=tcp&ech=" + url.QueryEscape(tc.raw) + "#fixed-ech"
			entries, err := ParseContentOrderPreserving([]byte(uri), "fixed-user04", false, nil)
			if err != nil {
				t.Fatalf("full URI parse failed: %v", err)
			}
			if len(entries) != 1 {
				t.Fatalf("full URI produced %d entries: %+v", len(entries), entries)
			}
			if entries[0].ParseError == "" {
				t.Fatalf("full URI silently accepted unsupported resolver: %+v", entries[0])
			}
			if entries[0].RawConfig != nil {
				t.Fatalf("unsupported resolver must not produce a runnable config: %+v", entries[0].RawConfig)
			}
		})
	}

	// Also cover the common spelling where the domain+DoH '+' and DoH URL
	// are left literal in the query instead of percent-encoding the whole value.
	for _, raw := range []string{
		"www.example.com+https://dns.google/dns-query",
		"https://dns.google/dns-query",
	} {
		uri := "vless://11111111-1111-1111-1111-111111111111@example.com:443?security=tls&encryption=none&type=tcp&ech=" + raw + "#fixed-ech-literal"
		entries, err := ParseContentOrderPreserving([]byte(uri), "fixed-user04-literal", false, nil)
		if err != nil || len(entries) != 1 || entries[0].ParseError == "" {
			t.Fatalf("literal-query unsupported resolver was not rejected: raw=%q entries=%+v err=%v", raw, entries, err)
		}
	}

	static := "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
	if opts, _ := parseECHParamChecked(static); opts == nil || opts["config"] != static {
		t.Fatalf("static Base64 ECH must remain supported: %#v", opts)
	}
	uri := "vless://11111111-1111-1111-1111-111111111111@example.com:443?security=tls&encryption=none&type=tcp&ech=" + url.QueryEscape(static) + "#fixed-ech-static"
	entries, err := ParseContentOrderPreserving([]byte(uri), "fixed-user04-static", false, nil)
	if err != nil || len(entries) != 1 {
		t.Fatalf("static Base64 full URI parse failed: entries=%+v err=%v", entries, err)
	}
	if entries[0].ParseError != "" || entries[0].RawConfig == nil {
		t.Fatalf("static Base64 full URI must remain runnable: %+v", entries[0])
	}
	opts, ok := entries[0].RawConfig["ech-opts"].(map[string]any)
	if !ok || opts["config"] != static {
		t.Fatalf("static Base64 full URI lost its ECH config: %#v", entries[0].RawConfig)
	}
}
