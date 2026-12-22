package parser

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestAuditStructuredInvalidSlotsAndMixedArray(t *testing.T) {
	cases := []struct {
		name, data string
		names      []string
		errors     []bool
	}{
		{"singbox", `{"outbounds":[{"type":"shadowsocks","tag":"first","server":"example.com","server_port":443,"method":"aes-128-gcm","password":"a"},{"type":"shadowsocks","tag":"broken","server":"example.com","server_port":0,"method":"aes-128-gcm","password":"a"},{"type":"direct","tag":"direct"},{"type":"shadowsocks","tag":"last","server":"example.com","server_port":443,"method":"aes-128-gcm","password":"a"}]}`, []string{"first", "broken", "last"}, []bool{false, true, false}},
		{"mixed", `["http://user:pass@example.com:1234#first", {"name":"second","type":"ss","server":"example.com","port":1234,"cipher":"aes-128-gcm","password":"x"}]`, []string{"first", "second"}, []bool{false, false}},
		{"xray", `{"outbounds":[{"protocol":"freedom"},{"protocol":"vless","tag":"bad","settings":{}},{"protocol":"trojan","tag":"last","settings":{"servers":[{"address":"example.com","port":443,"password":"x"}]}}]}`, []string{"bad", "last"}, []bool{true, false}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			entries, err := ParseContentOrderPreserving([]byte(tc.data), "test", false, nil)
			if err != nil {
				t.Fatal(err)
			}
			if len(entries) != len(tc.names) {
				t.Fatalf("got %d entries, want %d: %+v", len(entries), len(tc.names), entries)
			}
			for i, e := range entries {
				if e.Name != tc.names[i] || (e.ParseError != "") != tc.errors[i] {
					t.Fatalf("entry %d: %+v", i, e)
				}
			}
		})
	}
}

func TestAuditSIP008InvalidElementAndHostPort(t *testing.T) {
	cases := []struct {
		data   string
		n      int
		broken int
	}{
		{`{"servers":[{"server":"example.com","server_port":443,"method":"aes-128-gcm","password":"a"},null,{"server":"example.org","server_port":443,"method":"aes-128-gcm","password":"a"}]}`, 3, 1},
		{"http://a.example:80#first\nexample.org:8080\nhttp://b.example:80#last", 3, 1},
	}
	for _, c := range cases {
		entries, err := ParseContentOrderPreserving([]byte(c.data), "test", false, nil)
		if err != nil || len(entries) != c.n {
			t.Fatalf("count=%d err=%v", len(entries), err)
		}
		for i, e := range entries {
			if i == c.broken {
				if e.ParseError == "" {
					t.Fatalf("missing parse error at %d: %+v", i, e)
				}
				continue
			}
			if e.ParseError != "" || e.RawConfig == nil {
				t.Fatalf("expected valid entry at %d, got: %+v", i, e)
			}
		}
	}
}

func TestUnknownProtocolAndLegacyLineEndingsPreserveSlots(t *testing.T) {
	a := "http://example.com:8080#first"
	b := "unknownproxy://example.net:443#unsupported"
	c := "http://example.org:8081#last"
	for _, sep := range []string{"\n", "\r\n", "\r"} {
		entries, err := ParseContentOrderPreserving([]byte(a+sep+b+sep+c), "test", false, nil)
		if err != nil || len(entries) != 3 {
			t.Fatalf("sep=%q got=%d error=%v", sep, len(entries), err)
		}
		if entries[0].Name != "first" || entries[0].ParseError != "" || entries[0].RawConfig == nil ||
			entries[1].Name != "unsupported" || entries[1].ParseError == "" ||
			entries[2].Name != "last" || entries[2].ParseError != "" || entries[2].RawConfig == nil {
			t.Fatalf("sep=%q unexpected entries: %+v", sep, entries)
		}
	}
}

func TestBareHostCredentialsDoNotBecomePublicNodeFields(t *testing.T) {
	input := "example.com:443\nFAKE_USER@node.example:8443\nuser:FAKE_PASSWORD@other.example:9443\nunknownproxy://example.net#vless://FAKE_LINK@hidden.example:443"
	entries, err := ParseContentOrderPreserving([]byte(input), "test", false, nil)
	if err != nil || len(entries) != 4 {
		t.Fatalf("entries=%+v err=%v", entries, err)
	}
	for i, endpoint := range []string{"example.com:443", "node.example:8443", "other.example:9443"} {
		if entries[i].Name != endpoint || entries[i].Server != endpoint || entries[i].ParseError == "" {
			t.Fatalf("entry %d: %+v", i, entries[i])
		}
	}
	if strings.Contains(entries[3].Name, "FAKE") || strings.Contains(entries[3].Server, "FAKE") || entries[3].ParseError == "" {
		t.Fatalf("unknown link exposed credentials: %+v", entries[3])
	}
}

func TestEncodedLegacyCRPreservesSlots(t *testing.T) {
	raw := "http://example.com:8080#first\rhttp://example.org:8081#last"
	entries, err := ParseContentOrderPreserving([]byte(base64.RawURLEncoding.EncodeToString([]byte(raw))), "test", false, nil)
	if err != nil || len(entries) != 2 || entries[0].Name != "first" || entries[1].Name != "last" {
		t.Fatalf("entries=%+v error=%v", entries, err)
	}
}

func TestECHPreservesCaseSensitiveCredentials(t *testing.T) {
	for _, tc := range []struct{ link, password string }{
		{"hysteria2://secret@example.com:443?ech=true#node", "secret"},
		{"hysteria2://AbCd@example.com:443?ech=true#node", "AbCd"},
		{"hysteria2://abc%40xyz@example.com:443?ech=true#node", "abc@xyz"},
		{"hysteria2://Ab%40X%3AY@example.com:443?ech=true#node", "Ab@X:Y"},
	} {
		t.Run(tc.password, func(t *testing.T) {
			n := map[string]any{"type": "hysteria2", "server": "example.com", "port": 443, "password": tc.password}
			patchMihomoNodesFromLinks([]map[string]any{n}, []string{tc.link})
			if _, ok := n["ech-opts"]; !ok {
				t.Fatalf("patch missed credential")
			}
			if n["password"] != tc.password {
				t.Fatal("password changed")
			}
			e, err := ParseContentOrderPreserving([]byte(tc.link), "test", false, nil)
			if err != nil || len(e) != 1 || e[0].RawConfig == nil {
				t.Fatalf("parse failed %v", err)
			}
			if _, ok := e[0].RawConfig["ech-opts"]; !ok {
				t.Fatalf("full parse lost ECH; fake credential stored=%q", e[0].RawConfig["password"])
			}
		})
	}
	// Same endpoint with credentials differing only by case must never share patches.
	a := map[string]any{"type": "hysteria2", "server": "example.com", "port": 443, "password": "ABC"}
	b := map[string]any{"type": "hysteria2", "server": "example.com", "port": 443, "password": "abc"}
	patchMihomoNodesFromLinks([]map[string]any{a, b}, []string{"hysteria2://ABC@example.com:443?ech=upper", "hysteria2://abc@example.com:443?ech=lower"})
	if a["ech-opts"].(map[string]any)["config"] != "upper" || b["ech-opts"].(map[string]any)["config"] != "lower" {
		t.Fatal("case-sensitive credentials confused")
	}
}

func TestAuditProviderURLsAreDeterministic(t *testing.T) {
	root := map[string]any{"proxy-providers": map[string]any{
		"z": map[string]any{"url": "https://example.com/z"},
		"a": map[string]any{"url": "https://example.com/a"},
	}}
	for range 20 {
		got := ExtractClashProviderURLs(root)
		if len(got) != 2 || got[0] != "https://example.com/a" || got[1] != "https://example.com/z" {
			t.Fatalf("unexpected order: %v", got)
		}
	}
}

func TestNormalizeXHTTPCaseSplitHTTPAndWireGuardPeers(t *testing.T) {
	for _, netVal := range []string{"XHTTP", " splithttp "} {
		m := map[string]any{
			"name":       "n",
			"type":       "vless",
			"server":     "example.com",
			"port":       443,
			"network":    netVal,
			"xhttp-opts": map[string]any{"x-padding-bytes": "0-0"},
		}
		if !NormalizeNode(m) {
			t.Fatalf("NormalizeNode failed for network=%q", netVal)
		}
		if m["network"] != "xhttp" {
			t.Fatalf("network=%v, want xhttp", m["network"])
		}
		opts := m["xhttp-opts"].(map[string]any)
		if opts["path"] != "/" {
			t.Fatalf("xhttp-opts.path=%v, want /", opts["path"])
		}
		if _, exists := opts["x-padding-bytes"]; exists {
			t.Fatalf("x-padding-bytes 0-0 should be deleted: %+v", opts)
		}
	}

	wgPeers := map[string]any{
		"name":        "wg-peers",
		"type":        "wireguard",
		"private-key": "priv",
		"peers": []any{
			map[string]any{
				"server":     "198.51.100.1",
				"port":       51820,
				"public-key": "pub",
			},
		},
	}
	if !NormalizeNode(wgPeers) {
		t.Fatalf("NormalizeNode rejected valid WireGuard peers node: %+v", wgPeers)
	}
}
