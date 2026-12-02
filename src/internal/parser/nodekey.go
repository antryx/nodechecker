package parser

import "strings"

// 协议映射表：Key 为常见的缩写或别名，Value 为标准协议头
var protocolSchemes = map[string]string{
	"hysteria2":   "hysteria2://",
	"hy2":         "hysteria2://",
	"hysteria":    "hysteria://",
	"hy":          "hysteria://",
	"http":        "http://",
	"https":       "https://",
	"socks5":      "socks5://",
	"socks5h":     "socks5h://",
	"socks4":      "socks4://",
	"socks":       "socks://",
	"vmess":       "vmess://",
	"vless":       "vless://",
	"trojan":      "trojan://",
	"shadowsocks": "ss://",
	"ss":          "ss://",
	"ssr":         "ssr://",
	"ssd":         "ssd://",
	"tuic":        "tuic://",
	"tuic5":       "tuic://",
	"juicity":     "juicity://",
	"wireguard":   "wireguard://",
	"wg":          "wireguard://",
	"mieru":       "mierus://",
	"anytls":      "anytls://",
	"openvpn":     "openvpn://",
	"snell":       "snell://",
	"ssh":         "ssh://",
	"sudoku":      "sudoku://",
	"masque":      "masque://",
	"trusttunnel": "trusttunnel://",
}

var sortedProtocolKeys = []string{
	"shadowsocks", "trusttunnel", "hysteria2", "wireguard", "juicity",
	"hysteria", "socks5h", "socks4", "socks5", "openvpn", "sudoku",
	"masque", "vless", "vmess", "trojan", "https", "http2", "tuic5",
	"mieru", "anytls", "snell", "ssd",
	"http", "tuic", "ssr", "ssh", "hy2", "ss", "wg", "hy",
}

// IsKnownLinkScheme 判断分享链接的 scheme（不含 "://"，大小写不敏感）是否为解析器内置协议表中的一员。
// -validate 校验 inputs.manual_nodes 时用它，保证与解析器共用同一份协议清单，而不是各自维护一个缩写列表。
func IsKnownLinkScheme(scheme string) bool {
	scheme = strings.ToLower(strings.TrimSpace(scheme))
	if scheme == "mierus" { // 与 loader / convert 中的特判保持一致
		return true
	}
	_, ok := protocolSchemes[scheme]
	return ok
}
