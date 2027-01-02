package parser

import (
	"encoding/base64"
	"encoding/pem"
	"strings"
	"testing"
)

func TestProtocolTLSNameMapping(t *testing.T) {
	for _, tc := range []struct{ typ, field string }{
		{"trojan", "sni"}, {"hysteria", "sni"}, {"hysteria2", "sni"}, {"tuic", "sni"}, {"anytls", "sni"}, {"http", "sni"}, {"vless", "servername"}, {"vmess", "servername"},
	} {
		t.Run(tc.typ, func(t *testing.T) {
			other := "servername"
			if tc.field == "servername" {
				other = "sni"
			}
			node := map[string]any{"type": tc.typ, "server": "example.com", "port": 443, other: "edge.example"}
			if !NormalizeNode(node) || node[tc.field] != "edge.example" {
				t.Fatalf("mapping: %+v", node)
			}
			node[tc.field] = "explicit.example"
			NormalizeNode(node)
			if node[tc.field] != "explicit.example" {
				t.Fatalf("explicit value overwritten: %+v", node)
			}
		})
	}
}

func TestECHConfigAndSingBoxPorts(t *testing.T) {
	// TLS ECHConfigList with an X25519 public key. The resulting standard Base64 contains '+'.
	content := append([]byte{1, 0, 0x20, 0, 32}, []byte(strings.Repeat("\xff", 32))...)
	content = append(content, []byte{0, 4, 0, 1, 0, 1, 0, 11}...)
	content = append(content, []byte("example.com")...)
	content = append(content, 0, 0)
	config := append([]byte{0xfe, 0x0d, byte(len(content) >> 8), byte(len(content))}, content...)
	list := append([]byte{byte(len(config) >> 8), byte(len(config))}, config...)
	encoded := base64.StdEncoding.EncodeToString(list)
	if !strings.Contains(encoded, "+") {
		t.Fatal("fixture must contain +")
	}
	if got, _ := parseECHParamChecked(encoded); got["config"] != encoded {
		t.Fatalf("static ECH lost: %v", got)
	}
	if got, _ := parseECHParamChecked("ech.example+https://dns.example/dns-query"); got != nil {
		t.Fatalf("unsupported DNS resolver must not silently fall back: %v", got)
	}
	if _, err := parseECHParamChecked("ech.example+https://dns.example/dns-query"); err == nil {
		t.Fatal("DNS ECH resolver must return an explicit unsupported-format error")
	}
	pemText := pem.EncodeToMemory(&pem.Block{Type: "ECH CONFIGS", Bytes: list})
	lines := strings.Split(strings.TrimSpace(string(pemText)), "\n")
	if got := singBoxECHConfig(lines); got != encoded {
		t.Fatalf("PEM config: %q", got)
	}
	ports, first := singBoxPortRanges([]any{"1000:1002", "2000"})
	if ports != "1000-1002,2000" || first != 1000 {
		t.Fatalf("ports=%q first=%d", ports, first)
	}
	if ports, _ := singBoxPortRanges([]any{"65536", "20:10"}); ports != "" {
		t.Fatalf("invalid port accepted: %q", ports)
	}
}

func TestSingBoxTUICAndHysteriaOptions(t *testing.T) {
	nodes := ConvertSingBoxOutbounds([]any{
		map[string]any{"type": "tuic", "server": "example.com", "server_port": 443, "congestion_control": "bbr", "tls": map[string]any{"server_name": "front.example"}},
		map[string]any{"type": "hysteria2", "server": "example.com", "server_ports": []any{"1000:1002", "2000"}, "password": "pw", "tls": map[string]any{"server_name": "front.example"}},
	})
	if len(nodes) != 2 || nodes[0]["congestion-controller"] != "bbr" || nodes[0]["sni"] != "front.example" {
		t.Fatalf("tuic: %+v", nodes)
	}
	if nodes[1]["ports"] != "1000-1002,2000" || nodes[1]["port"] != 1000 || nodes[1]["sni"] != "front.example" {
		t.Fatalf("hysteria2: %+v", nodes)
	}
}
