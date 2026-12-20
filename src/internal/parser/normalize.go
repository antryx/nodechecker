package parser

import (
	"fmt"
	"log/slog"
	"math"
	"strconv"
	"strings"

	"github.com/goccy/go-json"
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

func hasCompleteWireGuardPeer(v any) bool {
	peers, ok := v.([]any)
	if !ok {
		return false
	}
	for _, rawPeer := range peers {
		pm, ok := rawPeer.(map[string]any)
		if !ok {
			continue
		}
		pk, _ := pm["public-key"].(string)
		s := strField(pm, "server")
		p := ToIntPort(pm["port"])
		if strings.TrimSpace(pk) != "" && s != "" && p > 0 && p <= 65535 {
			return true
		}
	}
	return false
}

func hasValidWireGuardPeerEndpoint(v any) bool {
	peers, ok := v.([]any)
	if !ok {
		return false
	}
	for _, rawPeer := range peers {
		pm, ok := rawPeer.(map[string]any)
		if !ok {
			continue
		}
		s := strField(pm, "server")
		p := ToIntPort(pm["port"])
		if s != "" && p > 0 && p <= 65535 {
			return true
		}
	}
	return false
}

func normalizeWsFields(m map[string]any) {
	pathV, hasPath := m["ws-path"]
	headV, hasHead := m["ws-headers"]

	if hasPath || hasHead {
		if hasPath {
			delete(m, "ws-path")
		}
		if hasHead {
			delete(m, "ws-headers")
		}

		wsOpts, ok := m["ws-opts"].(map[string]any)
		if !ok {
			wsOpts = make(map[string]any, 2)
		}
		if hasPath {
			wsOpts["path"] = pathV
		}
		if hasHead {
			wsOpts["headers"] = parseHeadersValue(headV)
		}
		m["ws-opts"] = wsOpts
		if _, ok := m["network"]; !ok {
			m["network"] = "ws"
		}
	} else if wsOpts, ok := m["ws-opts"].(map[string]any); ok {
		// 校验已存在的 ws-opts.headers，防止 Surge/Loon 字符串形式导致 Mihomo 解码失败
		if hStr, ok := wsOpts["headers"].(string); ok {
			wsOpts["headers"] = parseHeadersValue(hStr)
		}
	}

	// Mihomo 出站对 httpupgrade 的标准表示是 network: ws + ws-opts.v2ray-http-upgrade: true
	if netType, _ := m["network"].(string); netType == "httpupgrade" {
		m["network"] = "ws"
		wsOpts, _ := m["ws-opts"].(map[string]any)
		if wsOpts == nil {
			wsOpts = make(map[string]any, 3)
		}
		if huOpts, ok := m["httpupgrade-opts"].(map[string]any); ok {
			if p, ok := huOpts["path"]; ok && p != nil {
				wsOpts["path"] = p
			}
			if h := strField(huOpts, "host"); h != "" {
				if hStr, isStr := wsOpts["headers"].(string); isStr {
					wsOpts["headers"] = parseHeadersValue(hStr)
				}
				if hdrs, ok := wsOpts["headers"].(map[string]any); ok && hdrs != nil {
					hasHost := false
					for k := range hdrs {
						if strings.EqualFold(strings.TrimSpace(k), "host") {
							hasHost = true
							break
						}
					}
					if !hasHost {
						hdrs["Host"] = h
					}
				} else {
					wsOpts["headers"] = map[string]any{"Host": h}
				}
			}
		}
		// 无条件删除：Mihomo 不认识 httpupgrade-opts，若上游给的是字符串/数组等非 map 形态，
		// 之前「只在是 map 时才删」会残留该字段，导致整个节点被 Mihomo 判为未知字段。
		delete(m, "httpupgrade-opts")
		wsOpts["v2ray-http-upgrade"] = true
		m["ws-opts"] = wsOpts
	}
}

// parseHeadersValue 将 "Host:example.com|User-Agent:xxx" 等字符串转为 map[string]any
func parseHeadersValue(v any) any {
	s, ok := v.(string)
	if !ok {
		return v
	}
	s = strings.Trim(strings.TrimSpace(s), "\"'")
	if s == "" {
		return nil
	}
	headers := make(map[string]any, 2)
	// Surge/Loon 使用 "|" 或 ";" 分隔多个 Header；但 User-Agent / Cookie 值内可能自带 ";"，
	// 因此仅在 ";" 之后紧跟合法 HTTP Header 名称（token:）时才视作分隔符。
	for _, part := range splitHeaderParts(s) {
		if k, val, ok := strings.Cut(part, ":"); ok {
			k = strings.TrimSpace(k)
			val = strings.TrimSpace(val)
			if k != "" && val != "" {
				headers[k] = val
			}
		}
	}
	if len(headers) == 0 {
		return nil
	}
	return headers
}

func isHTTPHeaderChar(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
		strings.IndexByte("!#$%&'*+-.^_`|~", c) >= 0
}

var knownHeaderNames = map[string]struct{}{
	"host": {}, "user-agent": {}, "origin": {}, "cookie": {}, "set-cookie": {},
	"authorization": {}, "proxy-authorization": {}, "accept": {}, "accept-encoding": {},
	"accept-language": {}, "content-type": {}, "content-length": {}, "connection": {},
	"referer": {}, "location": {}, "server": {}, "date": {}, "cache-control": {},
	"pragma": {}, "expires": {}, "if-modified-since": {}, "if-none-match": {},
	"transfer-encoding": {}, "upgrade": {}, "sec-websocket-key": {},
	"sec-websocket-version": {}, "sec-websocket-protocol": {}, "sec-websocket-extensions": {},
}

// knownHeaderName 只把标准头和常见扩展头当作分号后的新 Header。任意
// `name:` 都不能触发切分：Firefox UA 中的 `; rv:109.0` 就是反例。
func knownHeaderName(name string) bool {
	name = strings.ToLower(name)
	if _, ok := knownHeaderNames[name]; ok {
		return true
	}
	return strings.HasPrefix(name, "x-") || strings.HasPrefix(name, "sec-")
}

func splitHeaderParts(s string) []string {
	var out []string
	for _, chunk := range strings.Split(s, "|") {
		chunk = strings.TrimSpace(chunk)
		if chunk == "" {
			continue
		}
		start := 0
		for i := 0; i < len(chunk); {
			if chunk[i] != ';' {
				i++
				continue
			}
			j := i + 1
			for j < len(chunk) && (chunk[j] == ' ' || chunk[j] == '\t') {
				j++
			}
			k := j
			for k < len(chunk) && isHTTPHeaderChar(chunk[k]) {
				k++
			}
			if k == j || k >= len(chunk) || chunk[k] != ':' || !knownHeaderName(chunk[j:k]) {
				i++
				continue
			}
			if p := strings.TrimSpace(chunk[start:i]); p != "" {
				out = append(out, p)
			}
			start = j
			i = k + 1
		}
		if p := strings.TrimSpace(chunk[start:]); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// FixupProxyLink 修复非标准链接头与常见转义
func FixupProxyLink(link string) string {
	if strings.Contains(link, "&amp;") {
		link = strings.ReplaceAll(link, "&amp;", "&")
	}
	if idx := strings.Index(link, "://"); idx > 0 {
		switch strings.ToLower(link[:idx]) {
		case "hy":
			return "hysteria://" + link[idx+3:]
		case "hy2":
			return "hysteria2://" + link[idx+3:]
		case "tuic5":
			return "tuic://" + link[idx+3:]
		case "socks5h":
			return "socks5://" + link[idx+3:]
		}
	}
	return link
}

// ToIntPort 覆盖常见 Go 数值类型，未知类型返回 0
func ToIntPort(v any) int {
	if v == nil {
		return 0
	}
	switch val := v.(type) {
	// 有符号整数
	case int:
		return val
	case int8:
		return int(val)
	case int16:
		return int(val)
	case int32:
		return int(val)
	case int64:
		return int(val)
	// 无符号整数（go-yaml 常用 uint64）；越界返回 0，避免回绕成负数
	case uint:
		if uint64(val) > math.MaxInt {
			return 0
		}
		return int(val)
	case uint8:
		return int(val)
	case uint16:
		return int(val)
	case uint32:
		if uint64(val) > math.MaxInt {
			return 0
		}
		return int(val)
	case uint64:
		if val > math.MaxInt {
			return 0
		}
		return int(val)
	// 浮点（JSON 默认 float64）；仅接受无小数部分且在 int 精确范围内的有限整数
	// 注意 64 位下 float64(math.MaxInt64) 会舍入到 2^63，必须用严格小于 0x1p63 判断。
	case float32:
		f := float64(val)
		if !floatInIntRange(f) {
			return 0
		}
		return int(f)
	case float64:
		if !floatInIntRange(val) {
			return 0
		}
		return int(val)
	// 很多 JSON 解析器开启 UseNumber 选项时会产生该类型
	case json.Number:
		if p, err := val.Int64(); err == nil && p >= math.MinInt && p <= math.MaxInt {
			return int(p)
		}
		return 0
	case string:
		s := strings.TrimSpace(val)
		if i := strings.IndexByte(s, '.'); i >= 0 {
			frac := s[i+1:]
			if i == 0 || frac == "" || strings.Trim(frac, "0") != "" {
				return 0
			}
			s = s[:i]
		}
		if p, err := strconv.Atoi(s); err == nil {
			return p
		}
		return 0
	default:
		return 0
	}
}

func floatInIntRange(f float64) bool {
	if math.IsNaN(f) || math.IsInf(f, 0) || math.Trunc(f) != f {
		return false
	}
	if strconv.IntSize == 64 {
		return f >= -0x1p63 && f < 0x1p63
	}
	return f >= math.MinInt && f <= math.MaxInt
}

// ToBool 极其宽容的布尔值转换函数
func ToBool(v any) bool {
	if v == nil {
		return false
	}
	if b, ok := v.(bool); ok {
		return b
	}
	var s string
	if str, ok := v.(string); ok {
		s = strings.ToLower(strings.TrimSpace(str))
	} else {
		s = strings.ToLower(strings.TrimSpace(fmt.Sprintf("%v", v)))
	}
	return s == "true" || s == "1" || s == "yes" || s == "on"
}

func toString(v any) string {
	switch val := v.(type) {
	case string:
		return val
	case int:
		return strconv.Itoa(val)
	case int8:
		return strconv.FormatInt(int64(val), 10)
	case int16:
		return strconv.FormatInt(int64(val), 10)
	case int32:
		return strconv.FormatInt(int64(val), 10)
	case int64:
		return strconv.FormatInt(val, 10)
	case uint:
		return strconv.FormatUint(uint64(val), 10)
	case uint8:
		return strconv.FormatUint(uint64(val), 10)
	case uint16:
		return strconv.FormatUint(uint64(val), 10)
	case uint32:
		return strconv.FormatUint(uint64(val), 10)
	case uint64:
		return strconv.FormatUint(val, 10)
	case uintptr:
		return strconv.FormatUint(uint64(val), 10)
	case float32:
		return strconv.FormatFloat(float64(val), 'f', -1, 32)
	case float64:
		return strconv.FormatFloat(val, 'f', -1, 64)
	case json.Number:
		return val.String()
	case bool:
		if val {
			return "true"
		}
		return "false"
	default:
		return ""
	}
}

func strField(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil {
			if s, ok := v.(string); ok {
				s = strings.TrimSpace(s)
				if s != "" {
					return s
				}
			} else if s := strings.TrimSpace(toString(v)); s != "" {
				return s
			}
		}
	}
	return ""
}

// 辅助函数：快速检查字符串是否全为数字
func isDigit(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isValidPortRange(pr string) bool {
	aStr, bStr, ok := strings.Cut(strings.TrimSpace(pr), "-")
	if !ok || !isDigit(aStr) || !isDigit(bStr) {
		return false
	}
	a, err1 := strconv.Atoi(aStr)
	b, err2 := strconv.Atoi(bStr)
	return err1 == nil && err2 == nil && a >= 1 && a <= b && b <= 65535
}

// extractShortID 从 Reality 配置中提取 short-id
func extractShortID(v any) string {
	switch val := v.(type) {
	case string:
		return val
	case []string:
		if len(val) > 0 {
			return val[0]
		}
		return ""
	case []any:
		if len(val) > 0 && val[0] != nil {
			return fmt.Sprintf("%v", val[0])
		}
		return ""
	case nil:
		return ""
	default:
		// 数字等其他类型：强制转字符串，并记录日志便于排查
		s := fmt.Sprintf("%v", val)
		slog.Debug("extractShortID: 非预期类型，已转换为字符串",
			"type", fmt.Sprintf("%T", v), "value", s)
		return s
	}
}

// knownClientFingerprints 与 mihomo component/tls/utls.go 的 fingerprints 表保持一致。
// 内核遇到表外取值只会打一条 Warn 然后退回标准库 TLS，握手指纹与订阅方预期不符且没有任何报错，
// 实测表现是「节点明明可用却频繁被拒/被墙」——所以这里显式纠正，并把原因写进调试日志。
var knownClientFingerprints = map[string]string{
	"chrome":  "chrome",
	"firefox": "firefox",
	"safari":  "safari",
	"ios":     "ios",
	"android": "android",
	"edge":    "edge",
	"360":     "360",
	"qq":      "qq",
	"random":  "random",

	// 不含 X25519MLKEM768 的经典指纹
	"chrome120":  "chrome120",
	"firefox120": "firefox120",
	"safari16":   "safari16",

	// 已废弃但内核仍认识的指纹
	"chrome_psk":                 "chrome_psk",
	"chrome_psk_shuffle":         "chrome_psk_shuffle",
	"chrome_padding_psk_shuffle": "chrome_padding_psk_shuffle",
	"chrome_pq":                  "chrome_pq",
	"chrome_pq_psk":              "chrome_pq_psk",
	"randomized":                 "randomized",
}

// clientFingerprintAliases 常见写法归一化（大小写不敏感）。
// 注意 "unsafe" 是机场面板的常见笔误：utls 没有这个指纹，内核会静默退回标准 TLS。
var clientFingerprintAliases = map[string]string{
	"chrome_auto":  "chrome",
	"firefox_auto": "firefox",
	"safari_auto":  "safari",
	"ios_auto":     "ios",
	"edge_auto":    "edge",
	"none":         "",
	"":             "",
}

// normalizeClientFingerprint 校验 client-fingerprint：
//   - 合法值原样保留（大小写归一）；
//   - 已知别名映射到内核实际认识的名称；
//   - 未知值（如 "unsafe"）删除该字段——内核本来也会退回标准 TLS，显式删除让行为可预期，
//     并在调试日志中记录，便于回答「为什么这个节点的 TLS 表现和订阅里写的不一样」。
func normalizeClientFingerprint(m map[string]any) {
	raw, ok := m["client-fingerprint"]
	if !ok {
		return
	}
	s, _ := raw.(string)
	s = strings.ToLower(strings.TrimSpace(s))
	if alias, isAlias := clientFingerprintAliases[s]; isAlias {
		s = alias
	}
	if s == "" {
		delete(m, "client-fingerprint")
		return
	}
	if v, known := knownClientFingerprints[s]; known {
		m["client-fingerprint"] = v
		return
	}
	slog.Debug("client-fingerprint 不在内核指纹表中，已删除以避免静默退回标准 TLS",
		"name", m["name"], "value", s)
	delete(m, "client-fingerprint")
}
