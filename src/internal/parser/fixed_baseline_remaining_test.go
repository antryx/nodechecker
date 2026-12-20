package parser

import (
	"net/netip"
	"testing"
)

func TestFixedBaselineM02RejectsSpecialAndTransitionIPs(t *testing.T) {
	for _, raw := range []string{
		"fec0::1", "fc00::1", "fe80::1", "100::1",
		"64:ff9b::1", "64:ff9b:1::1", "2001:db8::1",
		"2001:2::1", "2002::1", "3fff::1", "ff02::1",
	} {
		if isPublicProviderIP(netip.MustParseAddr(raw)) {
			t.Errorf("special/transition address %s was accepted as public", raw)
		}
	}
	for _, raw := range []string{"8.8.8.8", "2001:4860:4860::8888", "::ffff:8.8.8.8"} {
		if !isPublicProviderIP(netip.MustParseAddr(raw)) {
			t.Errorf("public address %s was rejected", raw)
		}
	}
}

func TestFixedBaselineM03NumericYAMLAndJSONScalarsSurvive(t *testing.T) {
	t.Run("xray numeric password and numeric tag", func(t *testing.T) {
		raw := []byte("protocol: trojan\ntag: 123456\nsettings:\n  servers:\n    - address: example.com\n      port: 443\n      password: 987654\n")
		entries, err := ParseContentOrderPreserving(raw, "numeric-xray", false, nil)
		if err != nil || len(entries) != 1 {
			t.Fatalf("parse failed: entries=%+v err=%v", entries, err)
		}
		if entries[0].Name != "123456" || entries[0].RawConfig["password"] != "987654" {
			t.Fatalf("numeric Xray scalars were lost: %+v", entries[0])
		}
	})

	t.Run("SIP008 numeric password and name", func(t *testing.T) {
		raw := []byte(`{"servers":[{"server":"example.com","server_port":443,"method":"aes-128-gcm","password":123456,"remarks":789}]}`)
		entries, err := ParseContentOrderPreserving(raw, "numeric-sip008", false, nil)
		if err != nil || len(entries) != 1 {
			t.Fatalf("parse failed: entries=%+v err=%v", entries, err)
		}
		if entries[0].Name != "789" || entries[0].RawConfig["password"] != "123456" {
			t.Fatalf("numeric SIP008 scalars were lost: %+v", entries[0])
		}
	})

	t.Run("sing-box numeric credentials and name", func(t *testing.T) {
		nodes := ConvertSingBoxOutbounds([]any{map[string]any{
			"type": "trojan", "tag": uint64(123456), "server": "example.com",
			"server_port": uint64(443), "password": uint64(987654),
		}})
		if len(nodes) != 1 || nodes[0]["name"] != "123456" || nodes[0]["password"] != "987654" {
			t.Fatalf("numeric Sing-Box scalars were lost: %+v", nodes)
		}
	})

	t.Run("XHTTP numeric options use Mihomo string fields", func(t *testing.T) {
		opts := map[string]any{}
		applyXhttpExtraMap(opts, map[string]any{
			"scMaxEachPostBytes":   uint64(1000000),
			"scMinPostsIntervalMs": uint64(30),
			"xPaddingKey":          uint64(123),
		})
		if opts["sc-max-each-post-bytes"] != "1000000" || opts["sc-min-posts-interval-ms"] != "30" || opts["x-padding-key"] != "123" {
			t.Fatalf("numeric XHTTP options were lost: %+v", opts)
		}
	})
}

func TestFixedBaselineM04MixedYAMLAndColumnZeroLinks(t *testing.T) {
	raw := []byte("proxies:\n" +
		"  - {name: yaml-node, type: ss, server: example.com, port: 443, cipher: aes-128-gcm, password: p}\n" +
		"- ss://YWVzLTEyOC1nY206cGFzcw@example.com:8388#markdown-ss\n" +
		"- vless://11111111-1111-1111-1111-111111111111@example.com:443#markdown-vless\n")
	entries, err := ParseContentOrderPreserving(raw, "mixed-markdown", false, nil)
	if err != nil {
		t.Fatalf("mixed parse failed: %v", err)
	}
	if len(entries) != 3 {
		t.Fatalf("got %d entries, want YAML node plus two links: %+v", len(entries), entries)
	}
	if entries[0].Name != "yaml-node" || entries[1].Name != "markdown-ss" || entries[2].Name != "markdown-vless" {
		t.Fatalf("mixed content order or links were lost: %+v", entries)
	}
	for _, entry := range entries {
		if entry.RawConfig == nil {
			t.Fatalf("valid mixed entry became an error placeholder: %+v", entry)
		}
	}
}

func TestFixedBaselineM06UnknownEqualsPasswordIsPositional(t *testing.T) {
	nodes := ParseBracketKVProxies([]byte("node = trojan, example.com, 443, ab=cd, udp=true\n"))
	if len(nodes) != 1 {
		t.Fatalf("got %d nodes: %+v", len(nodes), nodes)
	}
	if nodes[0]["password"] != "ab=cd" {
		t.Fatalf("unknown key=value password was swallowed: %+v", nodes[0])
	}

	nodes = ParseBracketKVProxies([]byte("node = ss, example.com, 443, aes-128-gcm, a=b, udp=true\n"))
	if len(nodes) != 1 || nodes[0]["cipher"] != "aes-128-gcm" || nodes[0]["password"] != "a=b" {
		t.Fatalf("SS positional password containing '=' was corrupted: %+v", nodes)
	}
}
