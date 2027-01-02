package parser

import (
	"bytes"
	"fmt"
	"os"
	"strings"
	"sync"

	"github.com/antryx/nodechecker/internal/redact"
)

// ParseContentOrderPreserving 解析任意格式的订阅或本地文件内容，严格保持节点顺序与原始数量（绝不静默去重）
func ParseContentOrderPreserving(raw []byte, source string, expandProviders bool, fetcher func(string) ([]byte, error)) ([]NodeEntry, error) {
	entries, warnings, err := parseContentWithWarnings(raw, source, expandProviders, fetcher)
	for _, warning := range warnings {
		fmt.Fprintf(os.Stderr, "[警告] %s\n", warning)
	}
	return entries, err
}

// parseContentWithWarnings 保留有效节点，同时把 provider 警告交给调用方统一展示。
func parseContentWithWarnings(raw []byte, source string, expandProviders bool, fetcher func(string) ([]byte, error)) ([]NodeEntry, []string, error) {
	var warnings []string
	entries, err := parseContentOrderPreserving(raw, source, expandProviders, fetcher, &warnings)
	return entries, warnings, err
}

func parseContentOrderPreserving(raw []byte, source string, expandProviders bool, fetcher func(string) ([]byte, error), warnings *[]string) ([]NodeEntry, error) {
	if warnings == nil {
		warnings = &[]string{}
	}
	// 编码自适应：剥离 BOM，并把 UTF-16 / GB18030（含 GBK）内容转为 UTF-8；不自动识别 Big5。
	data := decodeText(raw)
	data = normalizeLineEndings(data)
	data = bytes.TrimSpace(data)
	if len(data) == 0 {
		return nil, nil
	}

	// 0. 检查整段 ssd:// (ShadowsocksD) 订阅格式
	if len(data) >= 6 && strings.EqualFold(string(data[:6]), "ssd://") && !bytes.Contains(data, []byte("\n")) {
		if ssdNodes := parseSSDURI(string(data), source); len(ssdNodes) > 0 {
			return ssdNodes, nil
		}
	}

	// 1. 自动剥离最多 3 层整体 Base64 编码
	unwrapped := unwrapBase64Layers(data, 3)
	if len(unwrapped) != len(data) || !bytes.Equal(unwrapped, data) {
		data = normalizeLineEndings(unwrapped)
	}
	data = bytes.TrimPrefix(data, []byte{0xEF, 0xBB, 0xBF})
	data = bytes.TrimSpace(data)

	if len(data) >= 6 && strings.EqualFold(string(data[:6]), "ssd://") && !bytes.Contains(data, []byte("\n")) {
		if ssdNodes := parseSSDURI(string(data), source); len(ssdNodes) > 0 {
			return ssdNodes, nil
		}
	}

	// 2. 尝试带注释的 Sing-Box / Xray JSON 配置
	if sbNodes := ParseSingBoxWithMetadata(data); len(sbNodes) > 0 {
		return mapsToEntries(sbNodes, source), nil
	}

	// 3. 尝试结构化 YAML / JSON（Clash YAML、Sing-Box JSON、Xray JSON、SIP008 JSON 等）
	var generic any
	providersExpanded := false
	if looksStructured(data) && safeYAMLUnmarshal(data, &generic) == nil {
		switch val := generic.(type) {
		case map[string]any:
			var entries []NodeEntry
			var providerURLs []string
			var providersFirst bool
			if _, ok := val["proxy-providers"]; ok && expandProviders && fetcher != nil {
				providersExpanded = true
				providerURLs, providersFirst = orderedClashProviderURLs(data, val)
			}
			if providersFirst {
				entries = append(entries, expandClashProviders(providerURLs, fetcher, warnings)...)
			}

			// 3a. Clash / Mihomo / Stash 格式: proxies: [...]
			if proxies, ok := val["proxies"].([]any); ok {
				entries = append(entries, parseClashProxySliceOrderPreserving(proxies, source)...)
			}

			// 3b. Clash proxy-providers 自动展开（有界并发拉取，按文档顺序拼接）
			if providersExpanded && !providersFirst {
				entries = append(entries, expandClashProviders(providerURLs, fetcher, warnings)...)
			}
			if len(entries) > 0 {
				return entries, nil
			}

			// 3c. SIP008 Shadowsocks 标准 JSON 格式: {"servers": [...]}
			if servers, ok := val["servers"].([]any); ok {
				if sipEntries := parseSIP008Servers(servers, source); len(sipEntries) > 0 {
					return sipEntries, nil
				}
			}

			// 3d. Sing-Box / Xray outbounds & endpoints
			var sbNodes []map[string]any
			if outbounds, ok := val["outbounds"].([]any); ok {
				if isXrayOutbounds(outbounds) {
					return mapsToEntries(ConvertXrayOutbounds(outbounds), source), nil
				}
				sbNodes = ConvertSingBoxOutbounds(outbounds)
			}
			if endpoints, ok := val["endpoints"].([]any); ok {
				sbNodes = append(sbNodes, ConvertSingBoxOutbounds(endpoints)...)
			}
			if len(sbNodes) > 0 {
				return mapsToEntries(sbNodes, source), nil
			}

			// 3e. 单条 Xray Outbound JSON 对象
			if _, hasProto := val["protocol"]; hasProto {
				if node := convertXrayOutbound(val); node != nil {
					return mapsToEntries([]map[string]any{node}, source), nil
				}
			}

			// 3f. 单条 Sing-Box / Clash 节点 YAML/JSON 对象（含 type 与 server）
			if _, hasType := val["type"]; hasType {
				if _, hasSrv := val["server"]; hasSrv {
					if isSingBoxOutboundObj(val) {
						return mapsToEntries(ConvertSingBoxOutbounds([]any{val}), source), nil
					}
					return parseClashProxySliceOrderPreserving([]any{val}, source), nil
				}
			}

			// 3g. 非标准协议字典 {"vless": [...], "hysteria2": [...]}
			if protoNodes := ConvertProtocolMap(val); len(protoNodes) > 0 {
				return mapsToEntries(protoNodes, source), nil
			}

		case []any:
			if len(val) == 0 {
				return nil, nil
			}
			var entries []NodeEntry
			for i, item := range val {
				switch v := item.(type) {
				case string:
					parsed, _ := parseLinesOrderPreserving([]byte(v), source)
					if len(parsed) == 0 {
						parsed = []NodeEntry{{Source: source, Name: fmt.Sprintf("未命名节点-%d", i+1), Type: "unknown", ParseError: "节点配置格式不合法"}}
					}
					entries = append(entries, parsed...)
				case map[string]any:
					if _, ok := v["type"]; ok {
						if isSingBoxOutboundObj(v) {
							entries = append(entries, mapsToEntries(convertSingBoxOutboundsAt([]any{v}, i), source)...)
						} else {
							entries = append(entries, parseClashProxySliceAt([]any{v}, source, i)...)
						}
						continue
					}
					if _, ok := v["protocol"]; ok {
						entries = append(entries, mapsToEntries(convertXrayOutboundsAt([]any{v}, i), source)...)
						continue
					}
					if _, hasPort := v["server_port"]; hasPort {
						if _, hasMethod := v["method"]; hasMethod {
							entries = append(entries, parseSIP008ServersAt([]any{v}, source, i)...)
							continue
						}
					}
					if nodes := ConvertGeneralJSONArray([]any{v}); len(nodes) > 0 {
						entries = append(entries, mapsToEntries(nodes, source)...)
						continue
					}
					entries = append(entries, NodeEntry{Source: source, Name: fmt.Sprintf("未命名节点-%d", i+1), Type: "unknown", ParseError: "节点配置格式不合法"})
				default:
					entries = append(entries, NodeEntry{Source: source, Name: fmt.Sprintf("未命名节点-%d", i+1), Type: "unknown", ParseError: "节点配置格式不合法"})
				}
			}
			return entries, nil
		}
	}

	// 4. 混合内容：顶级 proxies: 块与块外分享链接交错（例如订阅里同时贴了 Clash 片段和 v2ray 链接，
	//    或文件尾部混进一批 ss:// 链接导致整份内容不再是合法 YAML）。
	//    严格按文档顺序分段解析，块内节点与块外链接都不丢。
	if hasTopLevelProxies(data) || (expandProviders && fetcher != nil && hasTopLevelProviders(data)) {
		if mixed := parseMixedProxiesAndLinks(data, source, expandProviders && !providersExpanded, fetcher, warnings); len(mixed) > 0 {
			return mixed, nil
		}
	}

	// 5. 行级混合解析（严格逐行保序，兼容：V2Ray/AnyTLS/Hy2/SS/SSR/WG/SSD 分享链接、Surfboard/Surge/Loon [Proxy]、QuanX [server_local]、单行 YAML Flow、单行 Xray JSON、内联 Base64 块）
	entries, err := parseLinesOrderPreserving(data, source)
	if err == nil && len(entries) > 0 {
		return entries, nil
	}

	// 6. 最终兜底：从 HTML / Markdown 富文本中正则提取代理链接
	if fb := FallbackExtractV2Ray(data); len(fb) > 0 {
		return mapsToEntries(fb, source), nil
	}

	return nil, fmt.Errorf("未能识别订阅内容格式")
}

// A comment or scalar mentioning proxies: is not a top-level proxies block.
func hasTopLevelProxies(data []byte) bool {
	return hasTopLevelClashBlock(data, "proxies")
}

func hasTopLevelProviders(data []byte) bool {
	return hasTopLevelClashBlock(data, "proxy-providers")
}

func hasTopLevelClashBlock(data []byte, key string) bool {
	found := false
	forEachLine(data, func(line []byte) bool {
		if got, _ := clashMixedBlockKey(line); got == key {
			found = true
			return false
		}
		return true
	})
	return found
}

func clashMixedBlockKey(line []byte) (key string, rest []byte) {
	for _, candidate := range []string{"proxies", "proxy-providers"} {
		for _, prefix := range []string{candidate + ":", `"` + candidate + `":`, `'` + candidate + `':`} {
			if bytes.HasPrefix(line, []byte(prefix)) {
				return candidate, bytes.TrimSpace(line[len(prefix):])
			}
		}
	}
	return "", nil
}

func expandClashProviders(urls []string, fetcher func(string) ([]byte, error), warnings *[]string) []NodeEntry {
	if len(urls) > maxProviderRequests {
		*warnings = append(*warnings, fmt.Sprintf("订阅包含 %d 个 provider，超出单来源上限 %d，按文档顺序仅展开前 %d 个", len(urls), maxProviderRequests, maxProviderRequests))
		urls = urls[:maxProviderRequests]
	}
	if len(urls) == 0 {
		return nil
	}
	type provResult struct {
		entries []NodeEntry
		warn    string
	}
	results := make([]provResult, len(urls))
	sem := make(chan struct{}, min(4, len(urls)))
	var wg sync.WaitGroup
	for i, provURL := range urls {
		wg.Add(1)
		go func(idx int, u string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			data, err := fetcher(u)
			if err != nil {
				results[idx].warn = fmt.Sprintf("provider %s 拉取失败: %s", redact.URL(u), redact.Text(err.Error()))
				return
			}
			entries, err := parseContentOrderPreserving(data, u, false, nil, nil)
			if err != nil {
				results[idx].warn = fmt.Sprintf("provider %s 解析失败: %s", redact.URL(u), redact.Text(err.Error()))
				return
			}
			if len(entries) == 0 {
				results[idx].warn = fmt.Sprintf("provider %s 解析失败: 未解析到任何节点", redact.URL(u))
			} else if valid, invalid := countValidEntries(entries); valid == 0 {
				results[idx].warn = fmt.Sprintf("provider %s 解析失败: %d 条节点均无效", redact.URL(u), invalid)
			}
			results[idx].entries = entries
		}(i, provURL)
	}
	wg.Wait()
	var entries []NodeEntry
	for _, res := range results {
		if res.warn != "" {
			*warnings = append(*warnings, res.warn)
		}
		entries = append(entries, res.entries...)
	}
	return entries
}
