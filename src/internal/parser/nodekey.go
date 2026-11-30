package parser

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
