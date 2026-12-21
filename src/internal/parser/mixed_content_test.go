package parser

import (
	"encoding/base64"
	"os"
	"strings"
	"sync"
	"testing"
)

// TestMixedProxiesBlockAndLinksBothKept 覆盖 B6：
// 一份内容里既有可解析的 proxies: 块、又有块外分享链接时，旧实现只取块、直接 return，
// 块外链接被静默丢弃。这里要求两边都保留，且顺序与文档顺序一致。
func TestMixedProxiesBlockAndLinksBothKept(t *testing.T) {
	doc := `proxies:
  - name: block-1
    type: ss
    server: 192.0.2.10
    port: 8388
    cipher: aes-256-gcm
    password: pw1
  - name: block-2
    type: trojan
    server: 192.0.2.11
    port: 443
    password: pw2
vless://11111111-2222-3333-4444-555555555555@198.51.100.7:443?security=tls&type=ws#link-after-block
ss://YWVzLTI1Ni1nY206cHc@198.51.100.8:8389#ss-after-vless
`
	entries, err := ParseContentOrderPreserving([]byte(doc), "mixed", false, nil)
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	if len(entries) != 4 {
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			names = append(names, e.Name)
		}
		t.Fatalf("expected 4 entries (2 block + 2 links), got %d: %v", len(entries), names)
	}
	wantOrder := []string{"block-1", "block-2", "link-after-block", "ss-after-vless"}
	for i, want := range wantOrder {
		if !strings.Contains(entries[i].Name, want) {
			t.Errorf("entry %d name = %q, want contains %q", i, entries[i].Name, want)
		}
	}
}

// TestMixedLinksBeforeAndAfterBlock 链接出现在块前后两侧时都要保留，且不产生噪音行。
func TestMixedLinksBeforeAndAfterBlock(t *testing.T) {
	doc := `# 头部说明
vless://11111111-2222-3333-4444-555555555555@198.51.100.7:443?security=tls&type=ws#before

proxies:
  - name: mid
    type: ss
    server: 192.0.2.10
    port: 8388
    cipher: aes-256-gcm
    password: pw1

port: 7890
mode: rule
trojan://pw@198.51.100.9:443#after
`
	entries, err := ParseContentOrderPreserving([]byte(doc), "mixed2", false, nil)
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name)
	}
	if len(entries) != 3 {
		t.Fatalf("expected exactly 3 entries (before, block, after), got %d: %v", len(entries), names)
	}
	if !strings.Contains(names[0], "before") || !strings.Contains(names[1], "mid") || !strings.Contains(names[2], "after") {
		t.Errorf("order broken: %v", names)
	}
	for _, e := range entries {
		if e.ParseError != "" {
			t.Errorf("unexpected parse error row: %+v", e)
		}
	}
}

// TestBrokenProxiesBlockFallsBackToLineParsing 块本身 YAML 语法损坏时仍要逐行保底，不能整份丢弃。
func TestBrokenProxiesBlockFallsBackToLineParsing(t *testing.T) {
	doc := `proxies:
  - name: ok-one
    type: ss
    server: 192.0.2.10
    port: 8388
    cipher: aes-256-gcm
    password: pw1
  - name: broken-yaml
    server: [unclosed
ss://YWVzLTI1Ni1nY206cHc@198.51.100.8:8389#tail-link
`
	entries, err := ParseContentOrderPreserving([]byte(doc), "broken-block", false, nil)
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	if len(entries) == 0 {
		t.Fatal("expected entries, got none")
	}
	if len(entries) != 3 || entries[0].Name != "ok-one" || entries[1].Name != "broken-yaml" || entries[2].Name != "tail-link" {
		t.Fatalf("recoverable block nodes/order changed: %v", namesOf(entries))
	}
	if entries[0].ParseError != "" || entries[0].RawConfig == nil {
		t.Errorf("valid sibling was not recovered: %+v", entries[0])
	}
	if entries[1].ParseError == "" {
		t.Errorf("malformed block node was accepted as valid: %+v", entries[1])
	}
	if entries[2].ParseError != "" || entries[2].RawConfig == nil {
		t.Errorf("tail link was not preserved: %+v", entries[2])
	}
}

// TestRealV2RayFreeSubscriptionAllLinksKept 用真实订阅固件做端到端保数：
// base64 订阅解码后 61 条链接，解析必须严格得到 61 行（1:1，不去重、不丢行）。
func TestRealV2RayFreeSubscriptionAllLinksKept(t *testing.T) {
	raw, err := os.ReadFile("testdata/v2rayfree_sub.b64")
	if err != nil {
		t.Skipf("fixture missing: %v", err)
	}
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil {
		decoded, err = base64.RawStdEncoding.DecodeString(strings.TrimSpace(string(raw)))
		if err != nil {
			t.Fatalf("fixture not base64: %v", err)
		}
	}
	links := strings.Split(strings.TrimSpace(string(decoded)), "\n")
	want := 0
	for _, l := range links {
		if strings.TrimSpace(l) != "" {
			want++
		}
	}
	entries, err := ParseContentOrderPreserving(raw, "https://example.com/sub", false, nil)
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	if len(entries) != want {
		t.Fatalf("strict 1:1 broken: %d links -> %d entries", want, len(entries))
	}
	// 行级链接不应被标成解析失败：它们是真实可用的订阅内容
	failed := 0
	for _, e := range entries {
		if e.ParseError != "" {
			failed++
			t.Logf("unexpected parse error: %s: %s", e.Name, e.ParseError)
		}
	}
	if failed > 0 {
		t.Errorf("%d/%d real links failed to parse", failed, len(entries))
	}
}

// TestRealClashSubscriptionAllProxiesKept 真实 Clash 订阅固件（含 client-fingerprint: unsafe 等边角）：
// 13 个 proxies 必须全部保留且顺序不变。
func TestRealClashSubscriptionAllProxiesKept(t *testing.T) {
	raw, err := os.ReadFile("testdata/shaoyouvip_all.yaml")
	if err != nil {
		t.Skipf("fixture missing: %v", err)
	}
	entries, err := ParseContentOrderPreserving(raw, "https://example.com/all.yaml", false, nil)
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	if len(entries) != 13 {
		t.Fatalf("expected 13 proxies, got %d: %v", len(entries), namesOf(entries))
	}
	for _, e := range entries {
		if e.ParseError != "" {
			t.Errorf("proxy %q rejected: %s", e.Name, e.ParseError)
		}
		if e.Server == "" {
			t.Errorf("proxy %q has empty server", e.Name)
		}
	}
	// client-fingerprint: unsafe 不是内核指纹，必须被删除而不是原样传给内核（否则静默退回标准 TLS）
	for _, e := range entries {
		if fp, ok := e.RawConfig["client-fingerprint"]; ok && fp == "unsafe" {
			t.Errorf("proxy %q kept invalid client-fingerprint %q", e.Name, fp)
		}
	}
}

func TestMixedProxiesProvidersAndLinksAllKept(t *testing.T) {
	doc := `trojan://pw@198.51.100.9:443#before
proxy-providers:
  z:
    type: http
    url: https://provider.example/b.yaml
  a:
    type: http
    url: https://provider.example/a.yaml
proxies:
  - {name: inline, type: ss, server: 192.0.2.10, port: 8388, cipher: aes-128-gcm, password: pw}
ss://YWVzLTEyOC1nY206cHc@198.51.100.8:8389#after
`
	var mu sync.Mutex
	calls := make(map[string]int)
	entries, err := ParseContentOrderPreserving([]byte(doc), "mixed", true, func(u string) ([]byte, error) {
		mu.Lock()
		calls[u]++
		mu.Unlock()
		if u == "https://provider.example/a.yaml" {
			return []byte("proxies:\n  - {name: provider-a, type: trojan, server: 192.0.2.11, port: 443, password: pw}\n"), nil
		}
		return []byte("trojan://pw@198.51.100.10:443#provider-b\n"), nil
	})
	if err != nil || strings.Join(namesOf(entries), ",") != "before,provider-b,provider-a,inline,after" {
		t.Fatalf("mixed order = %v, err=%v", namesOf(entries), err)
	}
	if calls["https://provider.example/a.yaml"] != 1 || calls["https://provider.example/b.yaml"] != 1 {
		t.Fatalf("provider requests = %v", calls)
	}
	for _, e := range entries {
		if e.ParseError != "" || e.RawConfig == nil {
			t.Errorf("invalid node %q: %+v", e.Name, e)
		}
	}
}

func TestStructuredClashProviderDocumentOrder(t *testing.T) {
	const providers = `proxy-providers:
  z:
    type: http
    url: https://provider.example/z.yaml
  a:
    type: http
    url: https://provider.example/a.yaml
`
	const inline = `proxies:
  - {name: inline, type: ss, server: 192.0.2.10, port: 8388, cipher: aes-128-gcm, password: pw}
`
	for _, tc := range []struct{ doc, want string }{
		{providers + inline, "provider-z,provider-a,inline"},
		{inline + providers, "inline,provider-z,provider-a"},
		{`{"proxy-providers":{"z":{"url":"https://provider.example/z.yaml"},"a":{"url":"https://provider.example/a.yaml"}},"proxies":[{"name":"inline","type":"ss","server":"192.0.2.10","port":8388,"cipher":"aes-128-gcm","password":"pw"}]}`, "provider-z,provider-a,inline"},
	} {
		entries, err := ParseContentOrderPreserving([]byte(tc.doc), "mixed", true, func(u string) ([]byte, error) {
			name := "provider-a"
			if strings.Contains(u, "/z.yaml") {
				name = "provider-z"
			}
			return []byte("trojan://pw@198.51.100.9:443#" + name), nil
		})
		if err != nil || strings.Join(namesOf(entries), ",") != tc.want {
			t.Fatalf("want %s; got %v, err=%v", tc.want, namesOf(entries), err)
		}
	}
}

func TestMixedProviderExpansionCanBeDisabled(t *testing.T) {
	const doc = `trojan://pw@198.51.100.9:443#before
proxy-providers:
  a:
    type: http
    url: https://provider.example/a.yaml
proxies:
  - {name: inline, type: ss, server: 192.0.2.10, port: 8388, cipher: aes-128-gcm, password: pw}
ss://YWVzLTEyOC1nY206cHc@198.51.100.8:8389#after
`
	for _, tc := range []struct {
		enabled bool
		fetch   func(string) ([]byte, error)
	}{
		{false, func(string) ([]byte, error) { t.Fatal("disabled provider fetched"); return nil, nil }},
		{true, nil},
	} {
		entries, err := ParseContentOrderPreserving([]byte(doc), "mixed", tc.enabled, tc.fetch)
		if err != nil || strings.Join(namesOf(entries), ",") != "before,inline,after" {
			t.Fatalf("enabled=%v: %v %v", tc.enabled, namesOf(entries), err)
		}
	}
}

func namesOf(entries []NodeEntry) []string {
	out := make([]string, 0, len(entries))
	for _, e := range entries {
		out = append(out, e.Name)
	}
	return out
}

func TestMixedProxyBlockPreservesInvalidSlots(t *testing.T) {
	doc := `proxies:
  - {name: first, type: ss, server: example.com, port: 443, cipher: aes-128-gcm, password: hello}
  - {name: broken, server: example.com, port: 443}
  - invalid-entry
  - {name: policy, type: select}
  - {name: last, type: trojan, server: example.com, port: 443, password: hello}
ss://YWVzLTEyOC1nY206aGVsbG8@example.net:443#tail
`
	entries, err := ParseContentOrderPreserving([]byte(doc), "mixed", false, nil)
	if err != nil || len(entries) != 5 {
		t.Fatalf("got %d entries, err=%v: %+v", len(entries), err, entries)
	}
	if entries[0].Name != "first" || entries[1].Name != "broken" || entries[1].ParseError == "" || entries[2].ParseError == "" || entries[3].Name != "last" || entries[4].Name != "tail" {
		t.Fatalf("invalid slots or order not preserved: %+v", entries)
	}
}
