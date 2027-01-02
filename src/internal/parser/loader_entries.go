package parser

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"github.com/antryx/nodechecker/internal/redact"
	"github.com/goccy/go-yaml"
)

func extractURIFragmentName(link string) string {
	// vmess://base64 的名称在 JSON ps 字段中，若无 # 则返回空。
	// 按 RFC 3986 从首个 # 起截取 fragment，避免节点名自带 #（如 "HK #01"）时丢掉前半段。
	idx := strings.IndexByte(link, '#')
	if idx < 0 || idx == len(link)-1 {
		return ""
	}
	frag := strings.TrimSpace(link[idx+1:])
	if unesc, err := url.PathUnescape(frag); err == nil && strings.TrimSpace(unesc) != "" {
		return strings.TrimSpace(unesc)
	}
	return frag
}

func mapsToEntries(nodes []map[string]any, source string) []NodeEntry {
	out := make([]NodeEntry, 0, len(nodes))
	for _, n := range nodes {
		if n == nil {
			continue
		}
		out = append(out, mapToEntry(n, "", source))
	}
	return out
}

// nodesToEntries 把内核转换结果统一成 NodeEntry：http 链接补 tls=false、NormalizeNode 过滤，
// 单节点时把显式名字当成节点名。三条转换兜底（扩展优先 / 标准 / 扩展收尾）共用同一套规则，
// 避免同一段循环抄三遍后只改到其中一处。
func nodesToEntries(nodes []map[string]any, scheme, explicitName, source string) []NodeEntry {
	var res []NodeEntry
	for _, n := range nodes {
		if scheme == "http" {
			if _, hasTLS := n["tls"]; !hasTLS {
				n["tls"] = false
			}
		}
		// Unsupported ECH options are a row-level parse error, not a reason to
		// silently drop the slot before NormalizeNode can handle the node.
		if err := echOptionsMapParseError(n); err != nil {
			n["_node_checker_parse_error"] = err.Error()
			res = append(res, mapToEntry(n, explicitName, source))
			continue
		}
		if !NormalizeNode(n) {
			continue
		}
		nameOverride := ""
		if len(nodes) == 1 {
			nameOverride = explicitName
		}
		res = append(res, mapToEntry(n, nameOverride, source))
	}
	return res
}

func mapToEntry(n map[string]any, explicitName, source string) NodeEntry {
	reason, _ := n["_node_checker_parse_error"].(string)
	if reason == "" {
		if err := echOptionsMapParseError(n); err != nil {
			reason = err.Error()
		}
	}
	if reason != "" {
		name := strings.TrimSpace(explicitName)
		if name == "" {
			name = strings.TrimSpace(toString(n["name"]))
		}
		return NodeEntry{Source: source, Name: name, Type: toString(n["type"]), ParseError: reason}
	}
	name := strings.TrimSpace(explicitName)
	if name != "" {
		n["name"] = name
	} else {
		name = strings.TrimSpace(toString(n["name"]))
	}
	typ := strings.ToLower(strings.TrimSpace(toString(n["type"])))
	srv := formatHostPort(toString(n["server"]), toString(n["port"]))
	if typ == "wireguard" && (strField(n, "server") == "" || ToIntPort(n["port"]) <= 0 || ToIntPort(n["port"]) > 65535) {
		if peers, ok := n["peers"].([]any); ok {
			for _, peer := range peers {
				if pm, ok := peer.(map[string]any); ok && strField(pm, "server") != "" && ToIntPort(pm["port"]) > 0 && ToIntPort(pm["port"]) <= 65535 {
					srv = formatHostPort(strField(pm, "server"), toString(pm["port"]))
					break
				}
			}
		}
	}
	if name == "" {
		name = fmt.Sprintf("%s-%s", typ, srv)
		n["name"] = name
	}
	return NodeEntry{
		Source:    source,
		Name:      name,
		Type:      typ,
		Server:    srv,
		RawConfig: n,
	}
}

func brokenURIEntry(explicitName, scheme, source, reason string) NodeEntry {
	name := redact.Text(explicitName)
	if name == "" {
		name = fmt.Sprintf("无名称的%s节点（解析失败）", scheme)
	}
	return NodeEntry{
		Source:     source,
		Name:       name,
		Type:       scheme,
		ParseError: reason,
	}
}

func formatHostPort(host, port string) string {
	host = strings.TrimSpace(host)
	port = strings.TrimSpace(port)
	if host == "" {
		return ""
	}
	if port == "" || port == "0" || port == "<nil>" {
		return host
	}
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		return fmt.Sprintf("[%s]:%s", host, port)
	}
	return fmt.Sprintf("%s:%s", host, port)
}

// orderedClashProviderURLs 使用 YAML 的键序保留 provider 及其相对 proxies 的文档顺序。
// 仅当输入不是有效 YAML 或缺少键序时，回退到 map 的确定性名称排序。
func orderedClashProviderURLs(data []byte, root map[string]any) ([]string, bool) {
	fallback := ExtractClashProviderURLs(root)
	var doc yaml.MapSlice
	if err := safeYAMLUnmarshal(data, &doc, yaml.UseOrderedMap()); err != nil {
		return fallback, false
	}
	providersPos, proxiesPos := -1, -1
	var names []string
	for i, item := range doc {
		switch item.Key {
		case "proxy-providers":
			providersPos = i
			if providers, ok := item.Value.(yaml.MapSlice); ok {
				for _, provider := range providers {
					if key, ok := provider.Key.(string); ok {
						names = append(names, key)
					}
				}
			}
		case "proxies":
			proxiesPos = i
		}
	}
	providersFirst := providersPos >= 0 && (proxiesPos < 0 || providersPos < proxiesPos)
	if len(names) == 0 {
		return fallback, providersFirst
	}
	provMap, _ := root["proxy-providers"].(map[string]any)
	var urls []string
	seen := make(map[string]bool, len(names))
	for _, key := range names {
		if seen[key] {
			continue
		}
		seen[key] = true
		if u := clashProviderURL(provMap[key]); u != "" {
			urls = append(urls, u)
		}
	}
	var remaining []string
	for key := range provMap {
		if !seen[key] {
			remaining = append(remaining, key)
		}
	}
	sort.Strings(remaining)
	for _, key := range remaining {
		if u := clashProviderURL(provMap[key]); u != "" {
			urls = append(urls, u)
		}
	}
	return urls, providersFirst
}

func clashProviderURL(raw any) string {
	pm, ok := raw.(map[string]any)
	if !ok {
		return ""
	}
	if u := strings.TrimSpace(toString(pm["url"])); u != "" {
		full := EnsureScheme(u)
		if !IsIgnoredURL(full) {
			return full
		}
	}
	return ""
}

// ExtractClashProviderURLs 从 Clash 配置的 proxy-providers 字段按 provider 名称字典序提取远程订阅地址
// （Go map 不保留 YAML 声明顺序，按键名排序保证输出与截断结果确定性）。
func ExtractClashProviderURLs(root map[string]any) []string {
	provMap, ok := root["proxy-providers"].(map[string]any)
	if !ok || len(provMap) == 0 {
		return nil
	}
	var urls []string
	keys := make([]string, 0, len(provMap))
	for key := range provMap {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		if u := clashProviderURL(provMap[key]); u != "" {
			urls = append(urls, u)
		}
	}
	return urls
}

var reFallbackProxyLinks = regexp.MustCompile(`(?i)(?:vmess|vless|ss|ssr|trojan|hysteria2|hy2|hysteria|tuic|anytls|wireguard|wg|mierus|mieru|snell|socks5|socks5h|socks)://[^\s"'<>` + "`" + `\x00-\x1f]+`)

// FallbackExtractV2Ray 从 HTML/Markdown 混排文本中正则提取代理分享链接（不去重、保序）
func FallbackExtractV2Ray(data []byte) []map[string]any {
	matches := reFallbackProxyLinks.FindAllString(string(data), -1)
	if len(matches) == 0 {
		return nil
	}
	var out []map[string]any
	for _, link := range matches {
		link = strings.TrimRight(link, ".,;)]}>\"'")
		scheme, _, ok := strings.Cut(link, "://")
		if !ok {
			continue
		}
		for _, entry := range parseSingleURIOrderPreserving(link, strings.ToLower(scheme), "") {
			if entry.ParseError == "" && entry.RawConfig != nil {
				out = append(out, entry.RawConfig)
			}
		}
	}
	return out
}
