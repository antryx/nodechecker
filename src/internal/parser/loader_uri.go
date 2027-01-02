package parser

import (
	"strings"

	"github.com/metacubex/mihomo/common/convert"
)

func isSingBoxOutboundObj(obj map[string]any) bool {
	if _, hasSP := obj["server_port"]; hasSP {
		return true
	}
	if _, hasTag := obj["tag"]; hasTag {
		if _, hasName := obj["name"]; !hasName {
			return true
		}
	}
	return false
}

// brokenBracketProxyEntry 保留无效 Surge/QuanX 节点的行位，不保留凭据。
func brokenBracketProxyEntry(line, section, source string) (NodeEntry, bool) {
	left, right, ok := strings.Cut(line, "=")
	if !ok {
		return NodeEntry{}, false
	}
	left = strings.Trim(strings.TrimSpace(left), "\"'")
	parts := splitBracketArgs(right)
	if left == "" {
		return NodeEntry{}, false
	}
	typ := strings.ToLower(strings.TrimSpace(parts[0]))
	name := left
	// server_local 中键是协议名；tag 是可选显示名。
	if section == "server_local" && isQuanXType(strings.ToLower(left)) {
		typ = strings.ToLower(left)
		name = typ
		for _, arg := range parts[1:] {
			key, value, found := strings.Cut(arg, "=")
			if found && strings.EqualFold(strings.TrimSpace(key), "tag") {
				if value = unquoteBracketValue(value); value != "" {
					name = value
				}
			}
		}
	} else {
		if _, policy := nonProxyTypes[typ]; policy {
			return NodeEntry{}, false
		}
		// 无 section 时必须是已知协议，避免把普通键值配置误认为节点。
		if section == "" && !isQuanXType(typ) && typ != "socks5-tls" && !IsKnownLinkScheme(typ) {
			return NodeEntry{}, false
		}
		if typ == "" {
			return NodeEntry{}, false
		}
	}
	return NodeEntry{Source: source, Name: name, Type: typ, ParseError: "节点配置字段缺失或不合法"}, true
}

// parseSingleURIOrderPreserving 解析一条或粘连的多条分享链接
// （绝不合并重复 IP/UUID，解析失败也保留对应槽位的错误记录）
func parseSingleURIOrderPreserving(rawLink, scheme, source string) []NodeEntry {
	// 同一物理行可能粘连了多条完整分享链接。在此统一拆分，覆盖行级订阅
	// 和 ParseProxyLinksAndConvert 两个入口；否则后一条 URI 会被误并入
	// 首条 URI 的 fragment，导致节点漏报和名称污染。
	if parts := splitConcatenatedProxyURIs(rawLink); len(parts) > 1 {
		var entries []NodeEntry
		for _, part := range parts {
			schemeIdx := strings.Index(part, "://")
			partScheme := "unknown"
			if schemeIdx > 0 {
				partScheme = strings.ToLower(part[:schemeIdx])
			}
			if schemeIdx <= 0 || !isValidSchemePrefix(part[:schemeIdx]) || !IsKnownLinkScheme(partScheme) {
				entries = append(entries, brokenURIEntry(extractURIFragmentName(part), partScheme, source, "节点链接格式解析失败"))
				continue
			}
			parsed := parseSingleURIOrderPreserving(part, partScheme, source)
			if len(parsed) == 0 {
				entries = append(entries, brokenURIEntry(extractURIFragmentName(part), partScheme, source, "节点链接格式解析失败"))
			} else {
				entries = append(entries, parsed...)
			}
		}
		return entries
	}

	cleaned, meta := stripInlineTrailingMeta(rawLink)
	if meta != "" && !strings.Contains(cleaned, "#") {
		if tag, _, _ := strings.Cut(meta, "|"); strings.TrimSpace(tag) != "" {
			cleaned += "#" + strings.TrimSpace(tag)
		}
	}

	// 提取 # 后的显式节点名（若有），避免底层转换器篡改同名后缀
	explicitName := extractURIFragmentName(cleaned)
	if err := echURIParseError(cleaned); err != nil {
		return []NodeEntry{brokenURIEntry(explicitName, scheme, source, err.Error())}
	}

	switch scheme {
	case "wireguard", "wg":
		if node := ParseWireGuardURI(cleaned); node != nil {
			return []NodeEntry{mapToEntry(node, explicitName, source)}
		}
		return []NodeEntry{brokenURIEntry(explicitName, "wireguard", source, "WireGuard 链接缺少密钥或参数错误")}

	case "ssr":
		if node := ParseSSRURI(cleaned); node != nil {
			return []NodeEntry{mapToEntry(node, explicitName, source)}
		}
		return []NodeEntry{brokenURIEntry(explicitName, "ssr", source, "SSR 链接解码失败")}
	}

	fixed := FixupProxyLink(cleaned)
	fixedBytes := []byte(fixed)

	// 1. 先检查是否需要走 ConvertsV2RayExtra（如明文 user:pass@ 的 http/socks5、snell://、mieru://）
	needExtraFirst := false
	switch scheme {
	case "snell", "mieru":
		needExtraFirst = true
	case "http", "https", "socks", "socks5", "socks5h":
		rest := cleaned[len(scheme)+3:]
		if pathIdx := strings.IndexAny(rest, "/?#"); pathIdx >= 0 {
			rest = rest[:pathIdx]
		}
		if atIdx := strings.IndexByte(rest, '@'); atIdx > 0 && strings.IndexByte(rest[:atIdx], ':') >= 0 {
			needExtraFirst = true
		}
	}

	triedExtra := false
	if needExtraFirst {
		triedExtra = true
		if extraNodes, err := ConvertsV2RayExtra(fixedBytes); err == nil {
			if res := nodesToEntries(extraNodes, scheme, explicitName, source); len(res) > 0 {
				return res
			}
		}
	}

	// 2. 标准 Mihomo V2Ray/通用 URI 解析（支持 ss, vmess, vless, anytls, trojan, hysteria, hysteria2, tuic, wireguard, mierus, masque 等）
	if stdNodes, err := convert.ConvertsV2Ray(fixedBytes); err == nil && len(stdNodes) > 0 {
		if needsMihomoLinkPatchStr(fixed) {
			patchMihomoNodesFromLinks(stdNodes, []string{fixed})
		}
		if res := nodesToEntries(stdNodes, scheme, explicitName, source); len(res) > 0 {
			return res
		}
	}

	// 3. 扩展转换兜底（若步骤 1 已尝试过则不重复调用）
	if !triedExtra {
		if extraNodes, err := ConvertsV2RayExtra(fixedBytes); err == nil {
			if res := nodesToEntries(extraNodes, scheme, explicitName, source); len(res) > 0 {
				return res
			}
		}
	}

	return []NodeEntry{brokenURIEntry(explicitName, scheme, source, "节点链接格式解析失败")}
}
