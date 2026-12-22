package parser

import "testing"

// -validate 通过 IsKnownLinkScheme 复用解析器的协议表，这里保证别名、大小写与 mierus 特判的行为稳定。
func TestIsKnownLinkScheme(t *testing.T) {
	known := []string{"ss", "SS", "shadowsocks", "ssr", "vmess", "vless", "trojan", "hysteria", "hy2", "hysteria2",
		"tuic", "wireguard", "wg", "anytls", "mieru", "mierus", "snell", "socks5", "socks5h", "http", "https", "ssd", "ssh", "masque"}
	for _, s := range known {
		if !IsKnownLinkScheme(s) {
			t.Errorf("IsKnownLinkScheme(%q) = false, 应为 true", s)
		}
	}
	for _, s := range []string{"", "ftp", "notaproto", "vles", "http2"} {
		if IsKnownLinkScheme(s) {
			t.Errorf("IsKnownLinkScheme(%q) = true, 应为 false", s)
		}
	}
	// 协议表中的每个 key 都应被识别，避免以后加协议时漏掉别名。
	for key := range protocolSchemes {
		if !IsKnownLinkScheme(key) {
			t.Errorf("protocolSchemes 中的 %q 未被 IsKnownLinkScheme 识别", key)
		}
	}
}
