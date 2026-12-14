package parser

import (
	"testing"

	"github.com/metacubex/mihomo/adapter"
)

func TestBatch9SSWebsocketPlugin(t *testing.T) {
	for _, mode := range []string{"ws", "wss"} {
		nodes := ParseBracketKVProxies([]byte("node = ss, example.com, 443, encrypt-method=aes-128-gcm, password=pass, obfs=" + mode + ", obfs-host=cdn.example.com, obfs-uri=/socket"))
		if len(nodes) != 1 {
			t.Fatalf("nodes: %#v", nodes)
		}
		n := nodes[0]
		opts, ok := n["plugin-opts"].(map[string]any)
		if n["plugin"] != "v2ray-plugin" || !ok || opts["mode"] != "websocket" || opts["host"] != "cdn.example.com" || opts["path"] != "/socket" || (mode == "wss" && opts["tls"] != true) {
			t.Fatalf("%s: %#v", mode, n)
		}
		if _, err := adapter.ParseProxy(n); err != nil {
			t.Fatalf("%s: %v", mode, err)
		}
	}
}
