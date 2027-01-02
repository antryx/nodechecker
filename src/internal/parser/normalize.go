package parser

import (
	"log/slog"
	"strings"
)

// nonProxyTypes 策略组/动作类型，不应作为节点保留
var nonProxyTypes = map[string]struct{}{
	"invalid":        {},
	"select":         {},
	"selector":       {},
	"url-test":       {},
	"urltest":        {},
	"fallback":       {},
	"load-balance":   {},
	"relay":          {},
	"block":          {},
	"direct":         {},
	"reject":         {},
	"reject-drop":    {},
	"reject-tinygif": {},
	"dns":            {},
	"dns-out":        {},
	"compatible":     {},
	"pass":           {},
	"ssid":           {},
}

// NormalizeNode 统一清洗节点字段并验证节点合法性
// 将各种非标准或类型不确定的字段转换为 Clash/Mihomo 标准格式
// 返回 bool 表示该节点是否为有效节点（有效返回 true，无效应当丢弃）
func NormalizeNode(m map[string]any) bool {
	if m == nil {
		return false
	}

	// YAML decoders commonly use uint64 for unquoted numeric scalars while
	// JSON uses float64. Credentials and display names are strings at the
	// Mihomo boundary; preserve their decimal value instead of dropping the
	// field (or silently replacing a numeric name with an automatic one).
	for _, key := range []string{
		"name", "tag", "remarks", "password", "passwd", "psk", "token",
		"uuid", "username", "user", "cipher", "method", "private-key",
		"public-key", "pre-shared-key", "auth-str", "obfs-password", "key",
	} {
		if value, ok := m[key]; ok && value != nil {
			if _, isString := value.(string); !isString {
				if text := toString(value); text != "" {
					m[key] = text
				}
			}
		}
	}

	// 1. 端口转换
	if p, ok := m["port"]; ok {
		if _, isInt := p.(int); !isInt {
			m["port"] = ToIntPort(p)
		}
	}

	// 2. Mihomo decoder 在处理非 bool 类型的布尔字段时可能 panic
	for _, field := range []string{
		"tls", "udp", "skip-cert-verify", "tfo",
		"allow-insecure", "allowInsecure", "xudp", "reuse-addr", "disable-sni",
	} {
		if val, ok := m[field]; ok {
			// 如果已经是 bool，跳过，避免不必要的写入
			if _, isBool := val.(bool); !isBool {
				m[field] = ToBool(val)
			}
		}
	}
	if _, hasSkip := m["skip-cert-verify"]; !hasSkip {
		if b, ok := m["allowInsecure"].(bool); ok {
			m["skip-cert-verify"] = b
		} else if b, ok := m["allow-insecure"].(bool); ok {
			m["skip-cert-verify"] = b
		}
	}

	// 3. 协议类型：仅接受字符串，防止数组/对象等复合值被格式化为伪协议名
	tObj, hasType := m["type"]
	if !hasType || tObj == nil {
		return false
	}
	ts, ok := tObj.(string)
	if !ok {
		return false
	}
	t := strings.ToLower(strings.TrimSpace(ts))
	if _, bad := nonProxyTypes[t]; bad || t == "" {
		return false
	}

	// 常见协议别名统一为 Mihomo 识别的标准名称
	switch t {
	case "https":
		t = "http"
		m["tls"] = true
	case "http2":
		t = "http"
		m["tls"] = true
	case "socks", "socks5h":
		t = "socks5"
	case "shadowsocks":
		t = "ss"
	case "hy2":
		t = "hysteria2"
	case "hy":
		t = "hysteria"
	case "wg":
		t = "wireguard"
	case "tuic5":
		t = "tuic"
	case "mierus":
		t = "mieru"
	}
	m["type"] = t

	// Mihomo 使用不同的 TLS 主机字段：VMess/VLESS 使用 servername，
	// Trojan/Hy/TUIC/AnyTLS/HTTP 使用 sni。显式目标字段优先，避免覆盖用户配置。
	switch t {
	case "trojan", "hysteria", "hysteria2", "tuic", "anytls", "http":
		if strField(m, "sni") == "" {
			if name := strField(m, "servername"); name != "" && name != "<nil>" {
				m["sni"] = name
			}
		}
	case "vmess", "vless":
		if strField(m, "servername") == "" {
			if name := strField(m, "sni"); name != "" && name != "<nil>" {
				m["servername"] = name
			}
		}
	}

	// 4. 协议特定的必要修正
	switch t {
	case "trojan":
		if _, hasTLS := m["tls"]; !hasTLS {
			m["tls"] = true
		}

	case "http":
		if _, hasTLS := m["tls"]; !hasTLS && ToIntPort(m["port"]) == 443 {
			m["tls"] = true
		}

	case "vmess", "vless":
		if t == "vmess" {
			if _, hasAlter := m["alterId"]; !hasAlter {
				m["alterId"] = 0
			} else {
				m["alterId"] = ToIntPort(m["alterId"])
			}
			if c, hasCipher := m["cipher"].(string); !hasCipher || strings.TrimSpace(c) == "" {
				m["cipher"] = "auto"
			}
		}
		if val, ok := m["security"].(string); ok && strings.EqualFold(val, "tls") {
			if _, hasTLS := m["tls"]; !hasTLS {
				m["tls"] = true
			}
		}
		if netTypeRaw, ok := m["network"].(string); ok {
			netType := strings.ToLower(strings.TrimSpace(netTypeRaw))
			switch netType {
			case "raw":
				m["network"] = "tcp"
			case "xhttp", "splithttp":
				m["network"] = "xhttp"
				xhttpOpts, _ := m["xhttp-opts"].(map[string]any)
				if xhttpOpts == nil {
					xhttpOpts = make(map[string]any, 1)
				}
				if _, hasPath := xhttpOpts["path"]; !hasPath {
					xhttpOpts["path"] = "/"
				}
				// 规避 Mihomo Issue #3068：x-padding-bytes 为 "0-0" 时建连会直接失败
				if pb, ok := xhttpOpts["x-padding-bytes"].(string); ok && pb == "0-0" {
					delete(xhttpOpts, "x-padding-bytes")
				}
				m["xhttp-opts"] = xhttpOpts
			}
		}

	case "hysteria2":
		// 下划线字段名 → 连字符字段名
		if val, exists := m["obfs_password"]; exists {
			m["obfs-password"] = val
			delete(m, "obfs_password")
		}
		if op, ok := m["obfs-password"].(string); ok && op != "" {
			if _, hasObfs := m["obfs"]; !hasObfs {
				m["obfs"] = "salamander"
			}
		}

	// WireGuard 致命参数拦截（兼容顶层 public-key 与 Mihomo 多 peer 数组 peers[].public-key；
	// 顶层缺公钥时要求单个 peer 同时具备公钥与合法端点，避免从两个残缺 peer 拼凑通过）
	case "wireguard":
		pk, _ := m["private-key"].(string)
		pubk, _ := m["public-key"].(string)
		if strings.TrimSpace(pk) == "" || (strings.TrimSpace(pubk) == "" && !hasCompleteWireGuardPeer(m["peers"])) {
			m["type"] = "invalid"
			slog.Debug("发现缺失公钥或私钥的畸形 WireGuard 节点，已拦截", "name", m["name"])
			return false
		}
	}

	// WS 扁平字段整合、headers 类型归一化与 httpupgrade 转换
	normalizeWsFields(m)
	normalizeClientFingerprint(m)

	// 5. 终极有效性校验（零分配路径；nonProxyTypes 已在步骤 3 拦截策略/动作类型）
	sv, ok := m["server"].(string)
	server := ""
	if ok {
		server = strings.TrimSpace(sv)
	}
	port := ToIntPort(m["port"])
	validPort := port > 0 && port <= 65535
	if t == "mieru" {
		if rawPR, hasPR := m["port-range"]; hasPR && rawPR != nil {
			pr, isStr := rawPR.(string)
			if isStr && strings.TrimSpace(pr) == "" {
				delete(m, "port-range")
			} else if isStr && isValidPortRange(pr) {
				validPort = true
				delete(m, "port") // Mihomo 规定 port 与 port-range 不可同时存在
			} else {
				return false
			}
		}
	}
	if (server == "" || server == "<nil>" || !validPort) && t == "wireguard" {
		if strings.TrimSpace(strField(m, "public-key")) != "" {
			return hasValidWireGuardPeerEndpoint(m["peers"])
		}
		return hasCompleteWireGuardPeer(m["peers"])
	}
	if server == "" || server == "<nil>" || !validPort {
		return false
	}

	return true
}
