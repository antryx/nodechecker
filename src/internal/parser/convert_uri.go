package parser

import (
	"cmp"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strconv"
	"strings"
)

// ConvertProtocolMap 处理非标准 JSON ({"vless": [...], "hysteria": [...]})
func ConvertProtocolMap(con map[string]any) []map[string]any {
	var allLinks []string

	// 遍历 Map，查找已知协议。JSON 对象键顺序在解码为 map 时已丢失，
	// 按键排序保证输出顺序确定性（不随 Go map 随机迭代序变化）。
	keys := make([]string, 0, len(con))
	for key := range con {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	for _, key := range keys {
		val := con[key]
		keyLower := strings.ToLower(key)
		prefix, isKnown := protocolSchemes[keyLower]
		if !isKnown {
			continue
		}

		addItem := func(item string) {
			item = strings.TrimSpace(item)
			if item == "" {
				allLinks = append(allLinks, keyLower+"://")
				return
			}
			if strings.Contains(item, "://") {
				allLinks = append(allLinks, FixupProxyLink(item))
				return
			}
			host, port := SplitHostPortLoose(item)
			if host != "" && port != "" {
				allLinks = append(allLinks, prefix+formatHostPort(host, port))
				return
			}
			allLinks = append(allLinks, keyLower+"://")
		}

		// 手动类型断言，避免反射带来的额外开销
		switch v := val.(type) {
		case []string:
			for _, item := range v {
				addItem(item)
			}
		case []any:
			for _, s := range v {
				if str, ok := s.(string); ok {
					addItem(str)
				} else {
					allLinks = append(allLinks, keyLower+"://")
				}
			}
		}
	}

	if len(allLinks) == 0 {
		return nil
	}

	// 这里 subURL 传空即可，因为协议已经在 key 中确定并拼接好了
	nodes := ParseProxyLinksAndConvert(allLinks, "")
	return nodes
}

// stripInlineTrailingMeta 在不破坏 "#fragment" 的前提下，剥离 URI 主体部分尾部附带的注释（如 " | AL | 2631ms | 3d"）。
// 返回清洗后的链接，以及可选的附加元信息文本（用于默认命名）。
func stripInlineTrailingMeta(link string) (cleaned, meta string) {
	head, frag, hasFrag := strings.Cut(link, "#")
	idx := strings.IndexAny(head, " \t|")
	if idx <= 0 {
		return link, ""
	}
	cleaned = head[:idx]
	rest := strings.TrimSpace(strings.TrimLeft(head[idx:], " \t|"))
	if hasFrag && frag != "" {
		cleaned += "#" + frag
	}
	return cleaned, rest
}

// ParseProxyLinksAndConvert 统一处理链接列表
// 能够同时处理 WireGuard, SSR (手动解析) 和 V2Ray/Clash 支持的标准协议 (调用 Mihomo)。
// subURL 仅记录来源，不参与协议判断。
//
// 逐条按输入顺序处理并输出：含合法协议头的链接走 parseSingleURIOrderPreserving
// （失败时产出解析错误占位节点，保证 1:1 行位）；此兼容入口收到纯 host:port 时
// 仍按 http(s)/socks5 三种常见协议展开（总数 >=10 万时只保留 HTTPS 以防节点数膨胀）。
// 普通订阅行由 parseLinesOrderPreserving 处理，缺少协议时保留错误槽位，不猜测。
func ParseProxyLinksAndConvert(links []string, subURL string) []map[string]any {
	var nodes []map[string]any
	appendEntries := func(entries []NodeEntry) {
		for _, entry := range entries {
			if entry.ParseError != "" {
				nodes = append(nodes, map[string]any{"name": entry.Name, "type": entry.Type, "_node_checker_parse_error": entry.ParseError})
			} else if entry.RawConfig != nil {
				nodes = append(nodes, entry.RawConfig)
			}
		}
	}

	for _, raw := range links {
		link := strings.TrimSpace(raw)
		if link == "" || strings.HasPrefix(link, "#") || strings.HasPrefix(link, "//") {
			continue
		}

		// 1. 含合法协议头的标准/非标分享链接。
		// 必须先校验 scheme 前缀合法性，防止 "IP:Port | tag | https://..." 或 HTML/Markdown 文本
		// 在 stripInlineTrailingMeta 截断后导致 link[:schemeIdx] 切片越界 panic。
		if schemeIdx := strings.Index(link, "://"); schemeIdx > 0 && isValidSchemePrefix(link[:schemeIdx]) {
			scheme := strings.ToLower(link[:schemeIdx])
			if len(link) <= schemeIdx+3 {
				appendEntries([]NodeEntry{brokenURIEntry("", scheme, subURL, "节点链接格式解析失败")})
				continue
			}
			appendEntries(parseSingleURIOrderPreserving(link, scheme, subURL))
			continue
		}

		// 2. 处理纯 IP:Port 或域名:Port（同样兼容 "1.2.3.4:8080 | AL | 100ms"）
		if idx := strings.IndexAny(link, " \t|"); idx > 0 {
			link = link[:idx]
		}
		host, port := SplitHostPortLoose(link)
		if host == "" || port == "" || !isDigit(port) {
			continue
		}
		pNum, err := strconv.Atoi(port)
		if err != nil {
			continue
		}
		baseName := fmt.Sprintf("Auto-%s:%s", host, port)
		direct := []map[string]any{
			{"type": "http", "server": host, "port": pNum, "tls": true, "name": baseName + "-HTTPS"},
		}
		if len(links) < 100000 {
			direct = append(direct,
				map[string]any{"type": "http", "server": host, "port": pNum, "tls": false, "name": baseName + "-HTTP"},
				map[string]any{"type": "socks5", "server": host, "port": pNum, "name": baseName + "-SOCKS5"},
			)
		}
		for _, node := range direct {
			if NormalizeNode(node) {
				nodes = append(nodes, node)
			}
		}
	}
	return nodes
}

// ParseWireGuardURI 解析 wireguard:// / wg:// 链接
func ParseWireGuardURI(link string) map[string]any {
	u, err := url.Parse(link)
	if err != nil {
		return nil
	}

	q := u.Query()
	// Base64 keys often appear unescaped in sharing URLs: Query converts '+' to space.
	for _, key := range []string{"privatekey", "private_key", "secretkey", "publickey", "public_key", "pub", "presharedkey", "pre_shared_key", "psk", "reserved"} {
		if values, ok := q[key]; ok {
			for i := range values {
				values[i] = strings.ReplaceAll(values[i], " ", "+")
			}
		}
	}
	privKey := ""
	if u.User != nil {
		privKey = u.User.Username()
	}
	if privKey == "" {
		privKey = cmp.Or(q.Get("privatekey"), q.Get("private_key"), q.Get("secretkey"))
	}

	node := map[string]any{
		"type":        "wireguard",
		"name":        cmp.Or(strings.TrimPrefix(u.Fragment, "#"), "wg-"+u.Hostname()),
		"server":      u.Hostname(),
		"port":        ToIntPort(u.Port()),
		"private-key": privKey,
		"udp":         true,
	}

	if pub := cmp.Or(q.Get("publickey"), q.Get("public_key"), q.Get("pub")); pub != "" {
		node["public-key"] = pub
	}
	if psk := cmp.Or(q.Get("presharedkey"), q.Get("pre_shared_key"), q.Get("psk")); psk != "" {
		node["pre-shared-key"] = psk
	}
	if mtu := q.Get("mtu"); mtu != "" {
		node["mtu"] = ToIntPort(mtu)
	}
	if addr := cmp.Or(q.Get("address"), q.Get("local_address")); addr != "" {
		for part := range strings.SplitSeq(addr, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			if strings.Contains(part, ":") {
				if !strings.Contains(part, "/") {
					part += "/128"
				}
				if _, ok := node["ipv6"]; !ok {
					node["ipv6"] = part
				}
			} else {
				if !strings.Contains(part, "/") {
					part += "/32"
				}
				if _, ok := node["ip"]; !ok {
					node["ip"] = part
				}
			}
		}
	}

	if res := q.Get("reserved"); res != "" {
		var reserved []int
		if strings.Contains(res, ",") {
			for p := range strings.SplitSeq(res, ",") {
				if i, err := strconv.Atoi(strings.TrimSpace(p)); err == nil {
					reserved = append(reserved, i)
				}
			}
		} else if decoded, err := decodeBase64Bytes([]byte(res)); err == nil && len(decoded) == 3 {
			for _, b := range decoded {
				reserved = append(reserved, int(b))
			}
		} else if i, err := strconv.Atoi(strings.TrimSpace(res)); err == nil {
			reserved = append(reserved, i)
		}
		if len(reserved) > 0 {
			node["reserved"] = reserved
		}
	}
	if !NormalizeNode(node) {
		return nil
	}
	return node
}

// ParseSSRURI 解析 ssr:// 链接 (Base64解码 + 参数提取)
// SSR 字段按协议明确是 Base64，不使用整段订阅的长度启发式。
// 解码失败时保留原值，兼容非标准分享链接。
func decodeSSRField(value string) string {
	decoded, err := decodeBase64Bytes([]byte(value))
	if err != nil {
		return value
	}
	return string(decoded)
}

func ParseSSRURI(link string) map[string]any {
	content := link
	if len(link) >= 6 && strings.EqualFold(link[:6], "ssr://") {
		content = link[6:]
	}
	// 清理末尾可能的备注标记
	if idx := strings.Index(content, "#"); idx > 0 {
		content = content[:idx]
	}

	decoded := string(TryDecodeBase64([]byte(strings.TrimSpace(content))))
	parts := strings.SplitN(decoded, "/?", 2)

	// 格式: host:port:protocol:method:obfs:password_base64
	fields := strings.Split(parts[0], ":")
	if len(fields) < 6 {
		return nil
	}

	n := len(fields)
	node := map[string]any{
		"type":     "ssr", // 兼容性处理
		"server":   strings.Join(fields[:n-5], ":"),
		"port":     ToIntPort(fields[n-5]),
		"cipher":   fields[n-3],
		"password": decodeSSRField(fields[n-1]),
		"protocol": fields[n-4],
		"obfs":     fields[n-2],
	}

	if len(parts) > 1 {
		for pair := range strings.SplitSeq(parts[1], "&") {
			kv := strings.SplitN(pair, "=", 2)
			if len(kv) == 2 {
				val := decodeSSRField(kv[1])
				switch kv[0] {
				case "remarks":
					node["name"] = val
				case "obfsparam":
					node["obfs-param"] = val
				case "protoparam":
					node["protocol-param"] = val
				}
			}
		}
	}
	// 默认名称
	if node["name"] == nil || node["name"] == "" {
		node["name"] = "ssr-" + toString(node["server"])
	}
	if !NormalizeNode(node) {
		return nil
	}
	return node
}

// ConvertGeneralJSONArray 处理通用对象数组 (主要是 Shadowsocks 导出的配置文件)
// 兼容标准 Clash 节点对象、旧式 Shadowsocks (SIP008) 导出格式，以及 Xray Outbounds 数组
// 输入: [{"server": "...","server_port": 1234, ...}, {"type": "vmess", ...}]
func ConvertGeneralJSONArray(list []any) []map[string]any {
	var nodes []map[string]any

	for _, item := range list {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}

		// 1. Xray Outbound 格式 ("protocol" + "settings")
		if _, hasProto := m["protocol"]; hasProto {
			if _, hasType := m["type"]; !hasType {
				if node := convertXrayOutbound(m); node != nil {
					nodes = append(nodes, node)
				}
				continue
			}
		}

		// 2. 已经包含 "type" 字段：标准/Clash 节点
		if _, hasType := m["type"]; hasType {
			// 复制一份再改写：m 来自上游解析结果，直接在上面写 name 属于别名写入，
			// 一旦同一 map 被多处引用（例如 provider 展开）就会互相污染。
			node := maps.Clone(m)
			if name, ok := m["remarks"].(string); ok && name != "" && node["name"] == nil {
				node["name"] = name
			}
			if NormalizeNode(node) {
				nodes = append(nodes, node)
			}
			continue
		}

		// 3. 旧式 Shadowsocks (SIP008) 格式(无 type, 有 server_port 和 method)
		// 格式特征: server_port, method, password
		if _, hasPort := m["server_port"]; hasPort {
			if _, hasMethod := m["method"]; hasMethod {
				// 这是一个 Shadowsocks 节点
				node := map[string]any{
					"type":     "ss",
					"server":   m["server"],
					"port":     ToIntPort(m["server_port"]),
					"cipher":   m["method"], // method -> cipher
					"password": m["password"],
				}

				// 处理插件 (Simple-obfs / V2ray-plugin)，与 SIP008 主路径
				// 共用解析和明确失败占位，避免两种输入语义不同。
				if plugin := strField(m, "plugin"); plugin != "" {
					if !applySIP008PluginValue(node, plugin, m["plugin_opts"]) {
						node["_node_checker_parse_error"] = "不支持的 Shadowsocks 插件或无效插件选项"
					}
				}

				// 命名处理：remarks -> name
				if name, ok := m["remarks"].(string); ok && name != "" {
					node["name"] = name
				} else {
					node["name"] = fmt.Sprintf("ss-%v:%d", m["server"], ToIntPort(m["server_port"]))
				}

				if NormalizeNode(node) {
					nodes = append(nodes, node)
				}
			}
		}
	}
	return nodes
}
