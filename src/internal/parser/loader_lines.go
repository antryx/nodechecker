package parser

import (
	"bytes"
	"fmt"
	"log/slog"
	"net"
	"regexp"
	"sort"
	"strings"
)

// looksLikeNodeLine 判断一行是否「明显是节点」，用于在非代理 INI 段之后识别混排文件里的节点行。
// 只认三种无歧义形态：分享链接（scheme://）、单行 YAML/JSON 对象（{...}）、裸 host:port。
// Surge/Loon 的规则行（DOMAIN-SUFFIX,example.com,DIRECT、URL-REGEX,^http://...、key=value）都不会命中：
// 逗号和 ^ 让 isValidSchemePrefix 直接失败，host:port 也会被多余的分隔符挡掉。
func looksLikeNodeLine(raw []byte) bool {
	line := bytes.TrimSpace(raw)
	if len(line) >= 2 && line[0] == '-' && line[1] == ' ' {
		line = bytes.TrimSpace(line[2:])
	}
	if len(line) == 0 {
		return false
	}
	head, _, _ := bytes.Cut(line, []byte("#"))
	if idx := bytes.Index(head, []byte("://")); idx > 0 && !bytes.ContainsAny(head, " \t") && isValidSchemePrefix(string(head[:idx])) {
		return true
	}
	if line[0] == '{' && line[len(line)-1] == '}' {
		return true
	}
	if _, _, _, ok := splitBareHostPort(string(line)); ok {
		return true
	}
	return false
}

func splitBareHostPort(line string) (host, port, endpoint string, ok bool) {
	endpoint = line
	if at := strings.LastIndexByte(line, '@'); at >= 0 {
		prefix := line[:at]
		eq, colon := strings.IndexByte(prefix, '='), strings.IndexByte(prefix, ':')
		if eq < 0 || (colon >= 0 && colon < eq) {
			endpoint = line[at+1:]
		}
	}
	host, port, err := net.SplitHostPort(endpoint)
	if err != nil || host == "" || strings.Contains(host, "=") || ToIntPort(port) <= 0 {
		return "", "", "", false
	}
	return host, port, endpoint, true
}

var reProxySchemeStart = func() *regexp.Regexp {
	// 只使用真正可解析的 scheme；http2 是 Clash 类型别名，不是分享链接 scheme。
	keys := make([]string, 0, len(protocolSchemes))
	for key := range protocolSchemes {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool {
		if len(keys[i]) != len(keys[j]) {
			return len(keys[i]) > len(keys[j])
		}
		return keys[i] < keys[j]
	})
	return regexp.MustCompile(`(?i)(?:` + strings.Join(keys, "|") + `)://`)
}()

// splitConcatenatedProxyURIs 处理订阅源中“两条分享链接被粘在同一物理行”的
// 情形。只有第二个 scheme 出现在首个 # 后、且片段前没有 ?/= 分隔时才拆分，
// 避免把 ws-headers 等查询值里的 Origin:https://... 误当成 another node。
// 返回 nil 表示不是可安全拆分的粘连行，调用方保留原有单行解析行为。
func splitConcatenatedProxyURIs(line string) []string {
	matches := reProxySchemeStart.FindAllStringIndex(line, -1)
	if len(matches) < 2 || matches[0][0] != 0 {
		return nil
	}
	firstFragment := strings.IndexByte(line, '#')
	if firstFragment < 0 {
		return nil
	}
	for _, match := range matches[1:] {
		start := match[0]
		if start <= firstFragment {
			continue
		}
		fragmentPrefix := line[firstFragment+1 : start]
		if strings.ContainsAny(fragmentPrefix, "?= \t\r\n") {
			continue
		}
		suffix := line[start:]
		if !strings.Contains(suffix, "#") && !strings.Contains(suffix, "@") {
			continue
		}
		rest := splitConcatenatedProxyURIs(suffix)
		if len(rest) == 0 {
			rest = []string{suffix}
		}
		return append([]string{line[:start]}, rest...)
	}
	return nil
}

// parseLinesOrderPreserving 按行及 URI 顺序解析所有行级订阅格式（绝不去重；
// 粘连 URI 会拆分，因此物理行数不等于最终节点槽位数）
func parseLinesOrderPreserving(data []byte, source string) ([]NodeEntry, error) {
	var entries []NodeEntry
	currentSection := ""

	var processLine func(rawLine []byte, depth int)
	processLine = func(rawLine []byte, depth int) {
		lineBytes := bytes.TrimSpace(rawLine)
		if len(lineBytes) == 0 {
			return
		}
		// 跳过注释行
		if lineBytes[0] == '#' || lineBytes[0] == ';' ||
			(len(lineBytes) >= 2 && lineBytes[0] == '/' && lineBytes[1] == '/') {
			return
		}

		// INI Section 跟踪（如 Surfboard/Surge 的 [General], [Proxy], [Proxy Group], [Rule], QuanX 的 [server_local]）
		if lineBytes[0] == '[' && lineBytes[len(lineBytes)-1] == ']' {
			currentSection = strings.ToLower(strings.TrimSpace(string(lineBytes[1 : len(lineBytes)-1])))
			return
		}

		// 若处于 Surfboard/Surge/QuanX 的非代理段（如 [Rule]、[Proxy Group]、[General]、[Host]），默认跳过。
		// 但真实订阅里经常是「一段 INI 配置 + 后面自由格式的节点」混排：这时段状态会一直粘着，
		// 把后面所有节点静默丢掉。因此只要这一行明显是节点，就认定段已经结束、复位后照常解析。
		if currentSection != "" && !isBracketProxySection(currentSection) {
			if !looksLikeNodeLine(lineBytes) {
				return
			}
			slog.Debug("非代理段后出现节点行，按混排文件处理并复位段状态", "section", currentSection)
			currentSection = ""
		}

		// 剥离 YAML 列表前缀 "- "
		trimmed := lineBytes
		if bytes.HasPrefix(trimmed, []byte("- ")) {
			trimmed = bytes.TrimSpace(trimmed[2:])
			if len(trimmed) == 0 {
				return
			}
		}

		// A. 内联 Base64 块递归展开（最多 2 层）
		if depth < 2 && len(trimmed) >= 16 && !bytes.Contains(trimmed, []byte("://")) &&
			bytes.IndexByte(trimmed, ':') < 0 &&
			trimmed[0] != '{' && looksLikeBase64(trimmed) {
			if dec, err := decodeBase64Bytes(trimmed); err == nil && isPrintableText(dec) &&
				(bytes.Contains(dec, []byte("://")) || bytes.Contains(dec, []byte("="))) {
				dec = normalizeLineEndings(bytes.TrimPrefix(dec, []byte{0xEF, 0xBB, 0xBF}))
				forEachLine(dec, func(dl []byte) bool {
					processLine(dl, depth+1)
					return true
				})
				return
			}
		}

		lineStr := string(trimmed)

		// B. ssd:// 单行链接
		if len(lineStr) >= 6 && strings.EqualFold(lineStr[:6], "ssd://") {
			if ssdEntries := parseSSDURI(lineStr, source); len(ssdEntries) > 0 {
				entries = append(entries, ssdEntries...)
				return
			}
		}

		// C. 标准或扩展代理 URI（vless://, anytls://, vmess://, ss://, ssr://, hy2://, hysteria2://, trojan://, tuic://, wg://, mieru://, snell://, socks5://, http:// 等）
		if schemeIdx := strings.Index(lineStr, "://"); schemeIdx > 0 && isValidSchemePrefix(lineStr[:schemeIdx]) {
			scheme := strings.ToLower(lineStr[:schemeIdx])
			if _, known := protocolSchemes[scheme]; known {
				entries = append(entries, parseSingleURIOrderPreserving(lineStr, scheme, source)...)
				return
			}
			// 这是类似节点链接但未知的协议，保留原槽位，不猜测连接方式。
			entries = append(entries, brokenURIEntry(extractURIFragmentName(lineStr), scheme, source, "不支持的代理协议"))
			return
		}

		// 无协议的 host:port 无法确定代理类型，保留为错误行而非猜测（排除含 '=' 的键值代理行）。
		// 若行含 user@host 或 user:pass@host，入口只保留 @ 后的 host:port；前缀可能是代理凭据。
		if _, _, hostPort, ok := splitBareHostPort(lineStr); ok {
			entries = append(entries, NodeEntry{Source: source, Name: hostPort, Type: "unknown", Server: hostPort, ParseError: "缺少代理协议"})
			return
		}

		// D. 单行 JSON / YAML Flow 对象（如 `{name: ..., type: vless, ...}` 或 Sing-Box / Xray 单行 outbound JSON）
		if trimmed[0] == '{' && trimmed[len(trimmed)-1] == '}' {
			var obj map[string]any
			if safeYAMLUnmarshal(trimmed, &obj) == nil && len(obj) > 0 {
				var sbEntries []NodeEntry
				if outbounds, ok := obj["outbounds"].([]any); ok {
					if isXrayOutbounds(outbounds) {
						entries = append(entries, mapsToEntries(ConvertXrayOutbounds(outbounds), source)...)
						return
					}
					sbEntries = append(sbEntries, mapsToEntries(ConvertSingBoxOutbounds(outbounds), source)...)
				}
				if endpoints, ok := obj["endpoints"].([]any); ok {
					sbEntries = append(sbEntries, mapsToEntries(ConvertSingBoxOutbounds(endpoints), source)...)
				}
				if len(sbEntries) > 0 {
					entries = append(entries, sbEntries...)
					return
				}
				if _, hasProto := obj["protocol"]; hasProto {
					if converted := ConvertXrayOutbounds([]any{obj}); len(converted) > 0 {
						entries = append(entries, mapsToEntries(converted, source)...)
					}
					return
				}
				if _, hasType := obj["type"]; hasType {
					if isSingBoxOutboundObj(obj) {
						entries = append(entries, mapsToEntries(ConvertSingBoxOutbounds([]any{obj}), source)...)
						return
					}
					entries = append(entries, parseClashProxySliceOrderPreserving([]any{obj}, source)...)
					return
				}
			}
		}

		// E. Surfboard / Surge / Loon / Shadowrocket / Quantumult X 键值配置行
		// 仅检查 '=' 左侧是否含 "://"：ws-headers="Origin:https://example.com" 等值内 URL 必须照常解析。
		if eqIdx := strings.IndexByte(lineStr, '='); eqIdx > 0 && !strings.Contains(lineStr[:eqIdx], "://") {
			if kvNodes := ParseBracketKVProxies(trimmed); len(kvNodes) > 0 {
				entries = append(entries, mapsToEntries(kvNodes, source)...)
				return
			}
			// 只保留能识别为节点的损坏键值行，策略动作及非代理配置不生成节点。
			if entry, ok := brokenBracketProxyEntry(lineStr, currentSection, source); ok {
				entries = append(entries, entry)
				return
			}
		}
	}

	forEachLine(data, func(rawLine []byte) bool {
		processLine(rawLine, 0)
		return true
	})

	if len(entries) == 0 {
		return nil, fmt.Errorf("未识别到有效行级节点")
	}
	return entries, nil
}
