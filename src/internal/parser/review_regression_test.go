package parser

import (
	"context"
	"github.com/antryx/nodechecker/internal/config"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

func TestReviewInvalidProxySlotAndSecret(t *testing.T) {
	input := `proxies:
  - {name: first, type: ss, server: example.com, port: 1234, cipher: aes-128-gcm, password: a}
  - malformed
  - {name: last, type: ss, server: example.com, port: 1234, cipher: aes-128-gcm, password: a}`
	entries, e := ParseContentOrderPreserving([]byte(input), "", false, nil)
	if e != nil || len(entries) != 3 {
		t.Fatalf("entries %d error %v", len(entries), e)
	}
	if entries[0].Name != "first" || entries[1].ParseError == "" || entries[2].Name != "last" {
		t.Fatalf("wrong order or missing error %+v", entries)
	}
	entries, e = ParseContentOrderPreserving([]byte("vless://fake-secret-for-test@invalid"), "", false, nil)
	if e != nil || len(entries) != 1 || entries[0].ParseError == "" || strings.Contains(entries[0].Name, "fake-secret") {
		t.Fatalf("unsafe broken entry %+v %v", entries, e)
	}
}
func TestReviewBatchNoDuplicationAndOrder(t *testing.T) {
	links := []string{"http://user:pass@127.0.0.1:1234#first", "socks5://user:pass@127.0.0.1:1234#second", "vless://secret-invalid"}
	maps := ParseProxyLinksAndConvert(links, "")
	entries := mapsToEntries(maps, "")
	if len(entries) != 3 {
		t.Fatalf("got %d", len(entries))
	}
	if entries[0].Name != "first" || entries[1].Name != "second" || entries[2].ParseError == "" {
		t.Fatalf("wrong order or no error: %+v", entries)
	}
}

// TestParseProxyLinksMixedOrderPreserving 回归：裸 host:port 与显式链接混合时，
// 输出必须按输入槽位顺序（裸 IP 就地展开为 HTTPS/HTTP/SOCKS5 三节点），
// 不得按类别重排（旧整批转换实现会把直接组装节点与批量转换节点分段拼接）。
func TestParseProxyLinksMixedOrderPreserving(t *testing.T) {
	links := []string{
		"1.2.3.4:8080",
		"http://user:pass@127.0.0.1:1234#first",
		"5.6.7.8:1080",
	}
	maps := ParseProxyLinksAndConvert(links, "")
	var names []string
	for _, m := range maps {
		name, _ := m["name"].(string)
		names = append(names, name)
	}
	want := []string{
		"Auto-1.2.3.4:8080-HTTPS", "Auto-1.2.3.4:8080-HTTP", "Auto-1.2.3.4:8080-SOCKS5",
		"first",
		"Auto-5.6.7.8:1080-HTTPS", "Auto-5.6.7.8:1080-HTTP", "Auto-5.6.7.8:1080-SOCKS5",
	}
	if len(names) != len(want) {
		t.Fatalf("got %d nodes %v, want %d", len(names), names, len(want))
	}
	for i := range want {
		if names[i] != want[i] {
			t.Fatalf("node %d = %q, want %q (all: %v)", i, names[i], want[i], names)
		}
	}
}

func TestParseProxyLinksDoesNotInferProtocolFromSourceName(t *testing.T) {
	for _, source := range []string{"socks.txt", "all.txt", "http2.txt", "https://example.test/vless.txt"} {
		nodes := ParseProxyLinksAndConvert([]string{"127.0.0.1:1080"}, source)
		if len(nodes) != 3 || nodes[0]["name"] != "Auto-127.0.0.1:1080-HTTPS" || nodes[1]["name"] != "Auto-127.0.0.1:1080-HTTP" || nodes[2]["name"] != "Auto-127.0.0.1:1080-SOCKS5" {
			t.Fatalf("source %q changed the legacy bare-host fallback: %+v", source, nodes)
		}
	}
	nodes := ParseProxyLinksAndConvert([]string{"http://127.0.0.1:8080#explicit"}, "socks.txt")
	if len(nodes) != 1 || nodes[0]["type"] != "http" || nodes[0]["name"] != "explicit" {
		t.Fatalf("source name overrode an explicit scheme: %+v", nodes)
	}
}

// TestConvertProtocolMapDeterministicOrder 回归：非标准协议字典的输出顺序
// 不得随 Go map 随机迭代序变化；按键名排序后 trojan 固定在 vless 之前。
func TestConvertProtocolMapDeterministicOrder(t *testing.T) {
	con := map[string]any{
		"vless":  []any{"vless://00000000-0000-0000-0000-000000000001@127.0.0.1:443#v1"},
		"trojan": []any{"trojan://pass@127.0.0.1:443#t1"},
	}
	for range 20 {
		nodes := ConvertProtocolMap(con)
		if len(nodes) != 2 {
			t.Fatalf("got %d nodes, want 2", len(nodes))
		}
		first, _ := nodes[0]["name"].(string)
		second, _ := nodes[1]["name"].(string)
		if first != "t1" || second != "v1" {
			t.Fatalf("order = [%q %q], want [t1 v1]", first, second)
		}
	}
}

func TestProviderPolicyVsExplicitSubscription(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("hello")) }))
	defer srv.Close()
	if got, e := fetchWithPolicyStatus(srv.URL, "test", 2, "", false, false, nil); e != nil || string(got) != "hello" {
		t.Fatalf("explicit local blocked: %q %v", got, e)
	}
	if _, e := fetchProviderWithBudget(context.Background(), srv.URL, config.InputsConfig{SubTimeoutSec: 2}, nil, 0); e == nil {
		t.Fatal("local provider allowed")
	}
	if _, e := fetchProviderWithBudget(context.Background(), "https://example.com/", config.InputsConfig{SubProxy: srv.URL}, nil, 0); e == nil {
		t.Fatal("unverifiable upstream proxy allowed")
	}
	if _, e := fetchWithPolicyStatus("file:///etc/passwd", "test", 2, "", false, false, nil); e == nil {
		t.Fatal("unsupported protocol")
	}
	for _, s := range []string{"127.0.0.1", "10.1.1.1", "169.254.169.254", "100.64.0.1", "::1", "fc00::1", "fe80::1"} {
		if isPublicProviderIP(netip.MustParseAddr(s)) {
			t.Fatalf("nonpublic allowed %s", s)
		}
	}
	if _, e := dialPublicProvider(context.Background(), "tcp", "127.0.0.1:12345"); e == nil {
		t.Fatal("loopback dial")
	}
}
