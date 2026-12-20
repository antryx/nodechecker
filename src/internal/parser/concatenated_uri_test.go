package parser

import (
	"strings"
	"testing"
)

func TestConcatenatedProxyURIsPreserveBothSlotsAndNames(t *testing.T) {
	// 与真实订阅中“首条 URI 的 fragment 直接接第二条 URI”相同的形状；
	// 使用文档保留地址和测试凭据，不依赖外网。
	first := "vless://11111111-2222-3333-4444-555555555555@198.51.100.7:443?security=tls&type=ws#first"
	second := "ss://YWVzLTI1Ni1nY206cHc@198.51.100.8:8389#second"
	entries, err := ParseContentOrderPreserving([]byte(first+second), "concatenated", false, nil)
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	if len(entries) != 2 {
		t.Fatalf("got %d entries, want 2: %+v", len(entries), entries)
	}
	if entries[0].Type != "vless" || entries[0].Name != "first" || entries[0].ParseError != "" {
		t.Errorf("first entry = %+v, want valid vless named first", entries[0])
	}
	if entries[1].Type != "ss" || entries[1].Name != "second" || entries[1].ParseError != "" {
		t.Errorf("second entry = %+v, want valid ss named second", entries[1])
	}
	for _, entry := range entries {
		if strings.Contains(entry.Name, "://") {
			t.Errorf("name contains another URI: %q", entry.Name)
		}
	}
}

func TestConcatenatedProxyURIsDoNotSplitURLsInsideQueryOrFragment(t *testing.T) {
	cases := []string{
		"vless://11111111-2222-3333-4444-555555555555@198.51.100.7:443?next=https://example.com#node",
		"vless://11111111-2222-3333-4444-555555555555@198.51.100.7:443#node?next=https://example.com",
		"vless://11111111-2222-3333-4444-555555555555@198.51.100.7:443#node https://example.com",
	}
	for _, line := range cases {
		if parts := splitConcatenatedProxyURIs(line); len(parts) != 0 {
			t.Errorf("splitConcatenatedProxyURIs(%q) = %q, want no split", line, parts)
		}
	}
}

func TestConcatenatedProxyURIsKeepFollowingLinesInOrder(t *testing.T) {
	first := "vless://11111111-2222-3333-4444-555555555555@198.51.100.7:443#first"
	second := "ss://YWVzLTI1Ni1nY206cHc@198.51.100.8:8389#second"
	last := "trojan://password@198.51.100.9:443#last"
	entries, err := ParseContentOrderPreserving([]byte("trojan://password@198.51.100.10:443#before\n"+first+second+"\n"+last), "order", false, nil)
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	if len(entries) != 4 {
		t.Fatalf("got %d entries, want 4: %+v", len(entries), entries)
	}
	wantNames := []string{"before", "first", "second", "last"}
	wantTypes := []string{"trojan", "vless", "ss", "trojan"}
	for i := range entries {
		if entries[i].Name != wantNames[i] || entries[i].Type != wantTypes[i] {
			t.Errorf("entry %d = %q/%q, want %q/%q", i, entries[i].Name, entries[i].Type, wantNames[i], wantTypes[i])
		}
	}
}
