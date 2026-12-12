package parser

import "testing"

// TestExtractAndParseProxiesFindMissingBlocks 覆盖 T2：这个函数此前完全没有测试。
func TestExtractAndParseProxiesFindMissingBlocks(t *testing.T) {
	doc := []byte(`port: 7890
proxies:
  - name: one
    type: ss
    server: 1.2.3.4
    port: 1
    cipher: aes-256-gcm
    password: x
rules:
  - MATCH,DIRECT
proxies:
  - name: two
    type: trojan
    server: 5.6.7.8
    port: 443
    password: y
`)
	nodes := ExtractAndParseProxies(doc)
	if len(nodes) != 2 {
		t.Fatalf("expected 2 proxies across blocks, got %d", len(nodes))
	}
	if nodes[0]["name"] != "one" || nodes[1]["name"] != "two" {
		t.Errorf("order broken: %v / %v", nodes[0]["name"], nodes[1]["name"])
	}
}

// TestExtractAndParseProxiesIgnoresPolicyGroups 策略组不应被当成节点。
func TestExtractAndParseProxiesIgnoresPolicyGroups(t *testing.T) {
	doc := []byte(`proxies:
  - name: sel
    type: select
    proxies: [a, b]
  - name: real
    type: ss
    server: 1.2.3.4
    port: 1
    cipher: aes-256-gcm
    password: x
`)
	nodes := ExtractAndParseProxies(doc)
	if len(nodes) != 1 || nodes[0]["name"] != "real" {
		t.Fatalf("policy group leaked into nodes: %v", nodes)
	}
}
