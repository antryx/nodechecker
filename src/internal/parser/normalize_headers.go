package parser

import (
	"strings"
)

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
