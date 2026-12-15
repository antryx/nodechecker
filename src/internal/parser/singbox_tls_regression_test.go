package parser

import "testing"

func TestSingBoxExplicitHTTPNoTLSOn443(t *testing.T) {
	input := []byte(`{"outbounds":[{"type":"http","tag":"plaintext","server":"example.com","server_port":443,"tls":{"enabled":false}}]}`)
	nodes := ParseSingBoxWithMetadata(input)
	if len(nodes) != 1 || !NormalizeNode(nodes[0]) {
		t.Fatalf("unexpected nodes: %#v", nodes)
	}
	if enabled, ok := nodes[0]["tls"].(bool); !ok || enabled {
		t.Fatalf("explicit TLS disabled lost during conversion: %#v", nodes[0])
	}
}
