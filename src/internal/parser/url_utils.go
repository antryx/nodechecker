package parser

import (
	"net/url"
	"strings"
)

// EnsureScheme 为缺协议头的订阅地址补全 scheme。
//
// 语义必须与 -validate 保持一致（validate.checkInputs 也用 https:// 补齐后检查）：
//   - 本机地址（127.0.0.1 / localhost / [::1]）保持 http，方便本地面板与自建订阅；
//   - 其余一律 https——订阅 URL 普遍带 token，默认 http 会让凭据明文过链路；
//     确实只有 http 的站点请在配置里显式写 http://。
func EnsureScheme(s string) string {
	// 常见路径（已带协议头）零分配返回：订阅与 provider 地址都会经过这里。
	if strings.Contains(s, "://") {
		return strings.TrimSpace(s)
	}
	if s = strings.TrimSpace(s); strings.Contains(s, "://") {
		return s
	}

	// 只切出 host 段（到 / ? # 或第一个冒号为止），避免 net.SplitHostPort 的分配。
	host := s
	if i := strings.IndexAny(host, "/?#"); i >= 0 {
		host = host[:i]
	}
	hostPort := host
	if i := strings.LastIndexByte(host, ':'); i > 0 && !strings.Contains(host[i:], "]") {
		host = host[:i]
	}
	host = strings.Trim(host, "[]")
	// 本机地址保持 http（本地面板 / 自建订阅），其余一律 https。
	if strings.EqualFold(host, "localhost") || host == "::1" ||
		strings.HasPrefix(strings.TrimPrefix(hostPort, "["), "127.") {
		return "http://" + s
	}

	return "https://" + s
}

// CleanURL 清洗 URL，移除首尾空白及尾部常见的误复制标点符号
func CleanURL(raw string) string {
	// 1. 去除首尾的标准空白符 (空格, 换行, Tab)
	s := strings.TrimSpace(raw)

	// 2. 定义尾部需要剔除的“垃圾字符”集合
	// "  : 双引号
	// '  : 单引号
	// `  : 反引号 (Markdown常用)
	// ,  : 逗号
	// ;  : 分号
	// .  : 句号 (虽然URL允许结尾有点，但在订阅链接场景下通常是句尾误复制)
	// )  : 右括号 (Markdown链接常用)
	// ]  : 右方括号
	// }  : 右大括号
	// >  : 大于号 (Email/引用常用)
	const cutset = "\"'`,;.)]}>"

	// 3. 循环移除尾部所有属于 cutset 的字符，直到遇到非 cutset 字符为止
	return strings.TrimRight(s, cutset)
}

// IsIgnoredURL 判断是否为不应被当作订阅的 URL（过滤 DoH、常见 DNS 地址等）
func IsIgnoredURL(rawURL string) bool {
	parsed, err := url.Parse(rawURL)
	if err != nil {
		return true // 连基本解析都失败的视为无效
	}

	// 1. 检查路径特征 (常见的 DoH 请求路径)
	path := strings.ToLower(parsed.Path)
	if path == "/dns-query" || path == "/dns-message" || path == "/resolve" {
		return true
	}

	// 2. 检查 Host 特征 (常见的公共 DNS 域名)
	host := strings.ToLower(parsed.Hostname())
	switch host {
	case "dns.google",
		"doh.pub",
		"cloudflare-dns.com",
		"dns.alidns.com",
		"dns.quad9.net",
		"doh.opendns.com",
		"dns.nextdns.io",
		"1.1.1.1",
		"1.0.0.1",
		"8.8.8.8",
		"8.8.4.4",
		"9.9.9.9",
		"223.5.5.5",
		"223.6.6.6":
		return true
	}

	return false
}
