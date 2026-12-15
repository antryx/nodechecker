package parser

import "testing"

func TestSingBoxExplicitTLSSettingSurvivesNormalization(t *testing.T) {
	for _, tc := range []struct {
		name, input string
		want        bool
	}{
		{"http disabled 443", `{"type":"http","tag":"plaintext","server":"example.com","server_port":443,"tls":{"enabled":false}}`, false},
		{"trojan disabled", `{"type":"trojan","tag":"plaintext","server":"example.com","server_port":443,"password":"pw","tls":{"enabled":false}}`, false},
		{"http enabled", `{"type":"http","tag":"secure","server":"example.com","server_port":80,"tls":{"enabled":true}}`, true},
		{"http tls object default", `{"type":"http","tag":"secure","server":"example.com","server_port":80,"tls":{}}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			nodes := ParseSingBoxWithMetadata([]byte(`{"outbounds":[` + tc.input + `]}`))
			if len(nodes) != 1 || !NormalizeNode(nodes[0]) {
				t.Fatalf("unexpected nodes: %#v", nodes)
			}
			if enabled, ok := nodes[0]["tls"].(bool); !ok || enabled != tc.want {
				t.Fatalf("TLS setting lost: %#v, want %v", nodes[0], tc.want)
			}
		})
	}
}
