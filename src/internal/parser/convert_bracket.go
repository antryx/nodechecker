package parser

import (
	"bytes"
	"fmt"
	"strings"
)

func isBracketProxySection(sec string) bool {
	switch sec {
	case "", "proxy", "proxies", "server", "server_local", "node", "nodes":
		return true
	}
	return false
}

func isQuanXType(t string) bool {
	switch t {
	case "shadowsocks", "ss", "ssr", "vmess", "vless", "trojan", "anytls", "hysteria2", "hy2", "tuic", "http", "https", "socks5":
		return true
	}
	return false
}

// splitBracketArgs preserves commas inside quoted values and common unquoted ALPN lists.
func splitBracketArgs(input string) []string {
	var args []string
	start := 0
	var quote byte
	escaped := false
	for i := 0; i < len(input); i++ {
		c := input[i]
		if escaped {
			escaped = false
			continue
		}
		if quote != 0 && c == '\\' {
			escaped = true
			continue
		}
		if quote != 0 && c == quote {
			quote = 0
		} else if quote == 0 && (c == '\'' || c == '"') {
			prefix := strings.TrimSpace(input[start:i])
			_, value, hasEquals := strings.Cut(prefix, "=")
			// Quotes delimit only a whole positional argument or value. An
			// apostrophe inside a bare password is an ordinary character.
			if prefix == "" || (hasEquals && strings.TrimSpace(value) == "") {
				quote = c
			}
		} else if quote == 0 && c == ',' {
			args = append(args, input[start:i])
			start = i + 1
		}
	}
	args = append(args, input[start:])
	out := make([]string, 0, len(args))
	for _, arg := range args {
		value := unquoteBracketValue(arg)
		if len(out) > 0 && strings.HasPrefix(strings.ToLower(strings.TrimSpace(out[len(out)-1])), "alpn=") &&
			(value == "h2" || value == "h3" || value == "http/1.1") {
			out[len(out)-1] += "," + value
		} else {
			out = append(out, arg)
		}
	}
	return out
}

var knownBracketKVKeys = map[string]struct{}{
	"tag": {}, "username": {}, "uuid": {}, "password": {}, "passwd": {},
	"psk": {}, "token": {}, "version": {}, "method": {}, "cipher": {}, "encrypt-method": {},
	"sni": {}, "servername": {}, "tls-host": {}, "tls-name": {},
	"udp": {}, "udp-relay": {}, "tfo": {}, "fast-open": {}, "tls": {}, "over-tls": {},
	"skip-cert-verify": {}, "allow-insecure": {}, "tls-verification": {},
	"obfs": {}, "obfs-host": {}, "host": {}, "obfs-uri": {}, "path": {}, "ws-path": {},
	"obfs-password": {}, "download-bandwidth": {}, "down": {}, "upload-bandwidth": {}, "up": {},
	"ports": {}, "mport": {}, "port-hopping": {},
	"client-fingerprint": {}, "fingerprint": {}, "fp": {},
	"congestion-controller": {}, "udp-relay-mode": {},
	"idle-session-check-interval": {}, "idle-session-timeout": {}, "min-idle-session": {},
	"ws": {}, "transport": {}, "ws-headers": {}, "flow": {}, "alpn": {},
	"reality-public-key": {}, "public-key": {}, "reality-short-id": {}, "short-id": {},
}

func isBracketKVArg(a string) bool {
	k, _, ok := strings.Cut(a, "=")
	if !ok {
		return false
	}
	kLower := strings.ToLower(strings.TrimSpace(k))
	if kLower == "" {
		return false
	}
	// Only schema-known options may be removed from the positional stream.
	// An arbitrary `ab=cd` can be a legitimate trojan/SS password containing
	// '='; treating every key-looking token as KV silently deletes credentials.
	// Unknown tokens are therefore preserved as positional values and passed
	// to the protocol/authentication layer unchanged.
	_, known := knownBracketKVKeys[kLower]
	return known
}

// Only remove a matched pair; a bare value can legitimately end in a quote.
func unquoteBracketValue(value string) string {
	value = strings.TrimSpace(value)
	if len(value) >= 2 && (value[0] == '\'' || value[0] == '"') && value[len(value)-1] == value[0] {
		return value[1 : len(value)-1]
	}
	return value
}

// ParseBracketKVProxies 解析 Surge / Surfboard / Loon / Shadowrocket / Quantumult X 配置
func ParseBracketKVProxies(data []byte) []map[string]any {
	if bytes.IndexByte(data, '=') < 0 {
		return nil
	}

	var nodes []map[string]any
	currentSection := ""

	forEachLine(data, func(rawLine []byte) bool {
		lineBytes := bytes.TrimSpace(rawLine)
		if len(lineBytes) == 0 {
			return true
		}
		if lineBytes[0] == '#' || lineBytes[0] == ';' || lineBytes[0] == '{' ||
			(len(lineBytes) > 1 && lineBytes[0] == '/' && lineBytes[1] == '/') {
			return true
		}

		// INI Section 跟踪：[Proxy], [Proxy Group], [Rule], [server_local] 等
		if lineBytes[0] == '[' && lineBytes[len(lineBytes)-1] == ']' {
			sec := strings.ToLower(strings.TrimSpace(string(lineBytes[1 : len(lineBytes)-1])))
			currentSection = sec
			return true
		}
		if !isBracketProxySection(currentSection) {
			return true
		}

		// 字节预检：跳过不含 '=' 或链接型 '=' 的行（避免 string 分配）
		eqIdx := bytes.IndexByte(lineBytes, '=')
		if eqIdx <= 0 || eqIdx == len(lineBytes)-1 {
			return true
		}
		if bytes.Contains(lineBytes[:eqIdx], []byte("://")) {
			return true
		}

		line := string(lineBytes)
		left, right, _ := strings.Cut(line, "=")
		left = strings.TrimSpace(left)
		right = strings.TrimSpace(right)
		if right == "" {
			return true
		}

		args := splitBracketArgs(right)
		leftLower := strings.ToLower(left)

		// ── 分支 A: Quantumult X [server_local] 格式:
		// shadowsocks=1.2.3.4:443, method=..., password=..., tag=Name
		if isQuanXType(leftLower) && len(args) >= 1 {
			hp := strings.TrimSpace(args[0])
			host, portStr := SplitHostPortLoose(hp)
			if host != "" && isDigit(portStr) {
				node := map[string]any{
					"type":   leftLower,
					"server": host,
					"port":   ToIntPort(portStr),
					"name":   fmt.Sprintf("%s-%s:%s", leftLower, host, portStr),
				}
				applyBracketKVParams(node, args[1:])
				if NormalizeNode(node) {
					nodes = append(nodes, node)
				}
				return true
			}
		}

		// ── 分支 B: Surge / Surfboard / Loon / Shadowrocket 格式:
		// [Tag] Name = type, server, port, ...
		if len(args) < 3 {
			return true
		}

		// 解析名称：仅剥离句首的 [Tag] 前缀，保留节点名末尾的 [01] 等标记
		name := left
		if strings.HasPrefix(left, "[") {
			if idx := strings.IndexByte(left, ']'); idx >= 0 {
				name = strings.TrimSpace(left[idx+1:])
			}
		}
		name = strings.Trim(name, "\"'")
		nameMissing := name == ""
		if nameMissing {
			name = "Unknown"
		}

		// 对分割后的字段进行 TrimSpace，防止 " 443" 解析失败
		typeStr := strings.ToLower(strings.TrimSpace(args[0]))
		serverStr := strings.TrimSpace(args[1])
		portStr := strings.TrimSpace(args[2])
		if serverStr == "" || !isDigit(portStr) {
			return true
		}

		node := map[string]any{
			"name":   name,
			"type":   typeStr,
			"server": serverStr,
			"port":   ToIntPort(portStr),
		}

		// 兼容 Shadowsocks 写法
		if typeStr == "socks5-tls" {
			node["type"] = "socks5"
			node["tls"] = true
		}

		// 只有缺失名称才用 server 补全；显式名称 Unknown 是用户数据，必须保留。
		if nameMissing {
			node["name"] = serverStr
		}

		var positional []string
		var kvArgs []string
		seenKV := false
		for _, a := range args[3:] {
			a = strings.TrimSpace(a)
			if a == "" {
				if !seenKV {
					positional = append(positional, "")
				}
				continue
			}
			quoted := len(a) >= 2 && (a[0] == '\'' || a[0] == '"') && a[len(a)-1] == a[0]
			if !quoted && isBracketKVArg(a) {
				seenKV = true
				kvArgs = append(kvArgs, a)
			} else {
				positional = append(positional, unquoteBracketValue(a))
			}
		}

		switch typeStr {
		case "ss", "shadowsocks":
			if len(positional) >= 2 {
				node["cipher"] = positional[0]
				node["password"] = positional[1]
			}
		case "vmess":
			if len(positional) >= 2 {
				node["cipher"] = positional[0]
				node["uuid"] = positional[1]
			} else if len(positional) == 1 {
				node["uuid"] = positional[0]
			}
		case "trojan", "hysteria2", "hy2", "anytls":
			if len(positional) >= 1 {
				node["password"] = positional[0]
			}
		case "vless":
			if len(positional) >= 1 {
				node["uuid"] = positional[0]
			}
		case "tuic":
			if len(positional) >= 2 {
				node["uuid"] = positional[0]
				node["password"] = positional[1]
			} else if len(positional) == 1 {
				node["token"] = positional[0]
			}
		case "http", "https", "socks5", "socks5-tls":
			if len(positional) >= 1 && positional[0] != "" {
				node["username"] = positional[0]
			}
			if len(positional) >= 2 && positional[1] != "" {
				node["password"] = positional[1]
			}
		}

		applyBracketKVParams(node, kvArgs)

		if NormalizeNode(node) {
			nodes = append(nodes, node)
		}
		return true
	})

	return nodes
}

func applyBracketKVParams(node map[string]any, params []string) {
	var pendingHost string
	ssWebsocket := false
	ssWebsocketTLS := false

	for _, kv := range params {
		kv = strings.TrimSpace(kv)
		k, v, ok := strings.Cut(kv, "=")
		if !ok {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(k))
		val := unquoteBracketValue(v)

		switch key {
		case "tag":
			if val != "" {
				node["name"] = val
			}
		case "username", "uuid":
			if node["type"] == "http" || node["type"] == "https" || node["type"] == "socks5" {
				node["username"] = val
			} else {
				node["uuid"] = val
			}
		case "password", "passwd":
			if node["type"] == "vmess" || node["type"] == "vless" {
				node["uuid"] = val
			} else {
				node["password"] = val
			}
		case "psk":
			node["psk"] = val
		case "token":
			node["token"] = val
		case "version":
			node["version"] = ToIntPort(val)
		case "method", "cipher", "encrypt-method":
			node["cipher"] = val
		case "sni", "servername", "tls-host", "tls-name":
			node["servername"] = val
		case "udp", "udp-relay", "tfo", "fast-open", "tls", "over-tls", "skip-cert-verify", "allow-insecure":
			switch key {
			case "udp-relay":
				node["udp"] = ToBool(val)
			case "fast-open":
				node["tfo"] = ToBool(val)
			case "over-tls":
				node["tls"] = ToBool(val)
			case "allow-insecure":
				node["skip-cert-verify"] = ToBool(val)
			default:
				node[key] = ToBool(val)
			}
		case "tls-verification":
			node["skip-cert-verify"] = !ToBool(val)
		case "obfs":
			switch strings.ToLower(val) {
			case "ws", "wss":
				if node["type"] == "ss" || node["type"] == "shadowsocks" {
					ssWebsocket = true
					ssWebsocketTLS = strings.EqualFold(val, "wss")
				} else {
					node["network"] = "ws"
					if strings.EqualFold(val, "wss") {
						node["tls"] = true
					}
				}
			case "http", "tls":
				if node["type"] == "ss" || node["type"] == "shadowsocks" {
					node["plugin"] = "obfs"
					pOpts, _ := node["plugin-opts"].(map[string]any)
					if pOpts == nil {
						pOpts = make(map[string]any, 2)
					}
					pOpts["mode"] = strings.ToLower(val)
					node["plugin-opts"] = pOpts
				} else {
					node["obfs"] = strings.ToLower(val)
				}
			default:
				node["obfs"] = val
			}
		case "obfs-host", "host":
			pendingHost = val
		case "obfs-uri", "path", "ws-path":
			node["ws-path"] = val
		case "obfs-password":
			node["obfs-password"] = val
		case "download-bandwidth", "down":
			node["down"] = val
		case "upload-bandwidth", "up":
			node["up"] = val
		case "ports", "mport", "port-hopping":
			node["ports"] = val
		case "client-fingerprint", "fingerprint", "fp":
			node["client-fingerprint"] = val
		case "congestion-controller":
			node["congestion-controller"] = val
		case "udp-relay-mode":
			node["udp-relay-mode"] = val
		case "idle-session-check-interval", "idle-session-timeout", "min-idle-session":
			node[key] = ToIntPort(val)
		case "ws":
			if ToBool(val) {
				node["network"] = "ws"
			}
		case "transport":
			node["network"] = strings.ToLower(val)
		case "ws-headers":
			node["ws-headers"] = val
		case "flow":
			node["flow"] = val
		case "alpn":
			var protocols []string
			for _, protocol := range strings.Split(val, ",") {
				if protocol = unquoteBracketValue(protocol); protocol != "" {
					protocols = append(protocols, protocol)
				}
			}
			node["alpn"] = protocols
		case "reality-public-key", "public-key":
			rOpts, _ := node["reality-opts"].(map[string]any)
			if rOpts == nil {
				rOpts = make(map[string]any, 2)
			}
			rOpts["public-key"] = val
			node["reality-opts"] = rOpts
			node["tls"] = true
		case "reality-short-id", "short-id":
			rOpts, _ := node["reality-opts"].(map[string]any)
			if rOpts == nil {
				rOpts = make(map[string]any, 2)
			}
			rOpts["short-id"] = val
			node["reality-opts"] = rOpts
		}
	}

	if ssWebsocket {
		opts := map[string]any{"mode": "websocket"}
		if ssWebsocketTLS || ToBool(node["tls"]) {
			opts["tls"] = true
		}
		if value, ok := node["skip-cert-verify"]; ok {
			opts["skip-cert-verify"] = value
		}
		if path, ok := node["ws-path"]; ok {
			opts["path"] = path
		}
		if headers, ok := node["ws-headers"]; ok {
			if parsed := parseHeadersValue(headers); parsed != nil {
				opts["headers"] = parsed
			}
		}
		if pendingHost != "" {
			opts["host"] = pendingHost
			pendingHost = ""
		}
		node["plugin"] = "v2ray-plugin"
		node["plugin-opts"] = opts
		for _, key := range []string{"network", "tls", "skip-cert-verify", "ws-path", "ws-headers"} {
			delete(node, key)
		}
	}

	if pendingHost != "" {
		if node["plugin"] == "obfs" {
			if pOpts, ok := node["plugin-opts"].(map[string]any); ok {
				pOpts["host"] = pendingHost
			}
		} else if node["network"] == "ws" {
			if _, has := node["ws-headers"]; !has {
				node["ws-headers"] = "Host:" + pendingHost
			}
		} else if _, has := node["servername"]; !has {
			node["servername"] = pendingHost
		}
	}
}

// isValidSchemePrefix 校验 s 是否为合法的 URI scheme 前缀（[a-zA-Z][a-zA-Z0-9+.-]*）
func isValidSchemePrefix(s string) bool {
	if s == "" {
		return false
	}
	c := s[0]
	if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
		return false
	}
	for i := 1; i < len(s); i++ {
		c = s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '+' || c == '-' || c == '.') {
			return false
		}
	}
	return true
}
