package parser

import (
	"bytes"
	"fmt"
	"maps"
	"strings"

	"github.com/antryx/nodechecker/internal/redact"
)

// parseMixedProxiesAndLinks 按文档顺序解析「Clash proxies: / proxy-providers: 块 + 块外分享链接」交错混排的内容。
// 典型场景：订阅尾部混入若干 ss:// / vless:// 链接导致整份 YAML 不再合法，
// 旧逻辑只抽取 proxies: 块并直接 return，块外链接被静默丢弃。这里逐段解析，任一方向都不丢行。
func parseMixedProxiesAndLinks(data []byte, source string, expandProviders bool, fetcher func(string) ([]byte, error), diagnostics ...*[]string) []NodeEntry {
	var out []NodeEntry
	var block, plain bytes.Buffer
	var warnings []string
	if len(diagnostics) > 0 && diagnostics[0] != nil {
		warnings = *diagnostics[0]
		defer func() { *diagnostics[0] = warnings }()
	}
	blockKind := ""
	blockItemIndent := -1
	blockHasStructuredItem := false

	flushBlock := func() {
		if block.Len() > 0 {
			raw := block.Bytes()
			if blockKind == "proxy-providers" {
				if expandProviders && fetcher != nil {
					var root map[string]any
					if err := safeYAMLUnmarshal(raw, &root); err != nil {
						warnings = append(warnings, fmt.Sprintf("proxy-providers 块解析失败: %s", redact.Text(err.Error())))
					} else {
						urls, _ := orderedClashProviderURLs(raw, root)
						out = append(out, expandClashProviders(urls, fetcher, &warnings)...)
					}
				}
			} else {
				var parsed struct {
					Proxies []any `yaml:"proxies"`
				}
				if err := safeYAMLUnmarshal(raw, &parsed); err == nil && parsed.Proxies != nil {
					// 与结构化 YAML 走同一条路径，保留损坏节点及其原始位置。
					out = append(out, parseClashProxySliceOrderPreserving(parsed.Proxies, source)...)
				} else if entries := parseBrokenClashProxyBlock(raw, source); len(entries) > 0 {
					// Whole-block YAML failed. Recover each top-level list item
					// independently instead of treating YAML fields such as
					// "port: 8388" as bare host:port subscription lines.
					out = append(out, entries...)
				}
			}
			block.Reset()
		}
		blockKind = ""
		blockItemIndent = -1
		blockHasStructuredItem = false
	}

	flushPlain := func() {
		if plain.Len() == 0 {
			return
		}
		raw := plain.Bytes()
		plain.Reset()
		// 纯配置文件（只有 port/mode 等标量键）不应被当成节点；含分享链接、INI 段、单行对象或键值代理行时解析。
		if !bytes.Contains(raw, []byte("://")) && !bytes.Contains(raw, []byte("[")) &&
			!bytes.Contains(raw, []byte("{")) && !bytes.Contains(raw, []byte("=")) {
			return
		}
		entries, err := parseLinesOrderPreserving(raw, source)
		if err != nil {
			return
		}
		for _, e := range entries {
			// 裸 host:port 之类非链接残留不属于混排订阅的有效行，避免产生噪音行
			if e.Type == "unknown" && e.ParseError == "缺少代理协议" {
				continue
			}
			out = append(out, e)
		}
	}

	forEachLine(data, func(line []byte) bool {
		trim := bytes.TrimSpace(line)
		if key, rest := clashMixedBlockKey(line); key != "" {
			flushPlain()
			flushBlock()
			blockKind = key
			blockItemIndent = -1
			blockHasStructuredItem = false
			block.Write(line)
			block.WriteByte('\n')
			// 流式写法 proxies: [...] / proxy-providers: {...} 单行即完整块。
			if len(rest) > 0 && ((key == "proxies" && rest[0] == '[') || (key == "proxy-providers" && rest[0] == '{')) {
				flushBlock()
			}
			return true
		}
		if blockKind != "" {
			indent := 0
			for indent < len(line) && (line[indent] == ' ' || line[indent] == '\t') {
				indent++
			}
			isList := bytes.Equal(trim, []byte("-")) || bytes.HasPrefix(trim, []byte("- "))
			isURIListItem := false
			if isList {
				content := bytes.TrimSpace(bytes.TrimPrefix(trim, []byte("-")))
				if idx := bytes.Index(content, []byte("://")); idx > 0 {
					isURIListItem = isValidSchemePrefix(string(content[:idx]))
				}
			}

			shouldFlush := false
			if blockKind == "proxy-providers" {
				if len(trim) > 0 && trim[0] != '#' {
					if indent == 0 {
						shouldFlush = true
					} else if blockItemIndent < 0 {
						blockItemIndent = indent
					} else if indent <= blockItemIndent {
						if idx := bytes.Index(trim, []byte("://")); idx > 0 && isValidSchemePrefix(string(trim[:idx])) {
							shouldFlush = true
						}
					}
				}
				if !shouldFlush {
					block.Write(line)
					block.WriteByte('\n')
					return true
				}
				flushBlock()
				plain.Write(line)
				plain.WriteByte('\n')
				return true
			}
			switch {
			case len(trim) == 0 || trim[0] == '#':
				// Blank and comment lines do not change the indentation of the
				// surrounding YAML block. A following dedented list item will
				// still flush it below.
			case blockItemIndent < 0 && isList:
				blockItemIndent = indent
				if !isURIListItem {
					blockHasStructuredItem = true
				}
			case blockItemIndent < 0 && indent == 0:
				// A top-level scalar/key after an empty proxies block belongs
				// to the plain mixed-content stream.
				shouldFlush = true
			case blockItemIndent >= 0 && indent < blockItemIndent:
				// In particular, a column-0 Markdown '- ss://...' after an
				// indented proxies item is not another YAML list item.
				shouldFlush = true
			case blockItemIndent >= 0 && indent == blockItemIndent && !isList:
				shouldFlush = true
			case blockItemIndent >= 0 && indent == blockItemIndent && isURIListItem && blockHasStructuredItem:
				// Also handle an unindented proxies list followed by Markdown
				// links, where indentation alone cannot distinguish the rows.
				shouldFlush = true
			}
			if !shouldFlush {
				block.Write(line)
				block.WriteByte('\n')
				return true
			}
			flushBlock()
		}
		plain.Write(line)
		plain.WriteByte('\n')
		return true
	})
	flushBlock()
	flushPlain()
	return out
}

// parseBrokenClashProxyBlock recovers top-level list items when one malformed
// item makes the complete proxies YAML document unparsable. Each item is still
// decoded as YAML; only items which cannot be decoded become error placeholders.
func parseBrokenClashProxyBlock(raw []byte, source string) []NodeEntry {
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	itemIndent := -1
	var starts []int
	for i := 1; i < len(lines); i++ {
		line := lines[i]
		trim := strings.TrimSpace(line)
		if trim == "" || strings.HasPrefix(trim, "#") {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " "))
		if trim != "-" && !strings.HasPrefix(trim, "- ") {
			continue
		}
		if itemIndent < 0 {
			itemIndent = indent
		}
		if indent == itemIndent {
			starts = append(starts, i)
		}
	}
	if len(starts) == 0 {
		return nil
	}

	out := make([]NodeEntry, 0, len(starts))
	for itemIdx, start := range starts {
		end := len(lines)
		if itemIdx+1 < len(starts) {
			end = starts[itemIdx+1]
		}
		itemLines := lines[start:end]
		itemRaw := []byte("proxies:\n" + strings.Join(itemLines, "\n") + "\n")
		var parsed struct {
			Proxies []any `yaml:"proxies"`
		}
		if err := safeYAMLUnmarshal(itemRaw, &parsed); err == nil && len(parsed.Proxies) == 1 {
			out = append(out, parseClashProxySliceAt(parsed.Proxies, source, itemIdx)...)
			continue
		}

		name := clashBlockItemField(itemLines, itemIndent, "name")
		typ := strings.ToLower(clashBlockItemField(itemLines, itemIndent, "type"))
		if _, policy := nonProxyTypes[typ]; policy {
			continue
		}
		if name == "" {
			name = fmt.Sprintf("未命名节点-%d", itemIdx+1)
		}
		if typ == "" {
			typ = "unknown"
		}
		server := clashBlockItemField(itemLines, itemIndent, "server")
		port := clashBlockItemField(itemLines, itemIndent, "port")
		out = append(out, NodeEntry{
			Source:     source,
			Name:       name,
			Type:       typ,
			Server:     formatHostPort(server, port),
			ParseError: "节点配置格式不合法",
		})
	}
	return out
}

// clashBlockItemField reads a direct field from one recovered list item. The
// first line may start with the YAML list marker; later direct fields are one
// indentation level deeper than the list marker.
func clashBlockItemField(lines []string, itemIndent int, key string) string {
	prefix := key + ":"
	for i, line := range lines {
		trim := strings.TrimSpace(line)
		if i == 0 {
			if trim == "-" {
				continue
			}
			trim = strings.TrimSpace(strings.TrimPrefix(trim, "-"))
		} else {
			indent := len(line) - len(strings.TrimLeft(line, " "))
			if indent != itemIndent+2 {
				continue
			}
		}
		if !strings.HasPrefix(trim, prefix) {
			continue
		}
		value := strings.TrimSpace(strings.TrimPrefix(trim, prefix))
		return strings.Trim(value, "\"'")
	}
	return ""
}

// parseClashProxySliceOrderPreserving 逐项转换 Clash proxies 列表，保留重复 IP 节点及格式错误节点的行位
func parseClashProxySliceOrderPreserving(proxies []any, source string) []NodeEntry {
	return parseClashProxySliceAt(proxies, source, 0)
}

func parseClashProxySliceAt(proxies []any, source string, indexOffset int) []NodeEntry {
	out := make([]NodeEntry, 0, len(proxies))
	for idx, item := range proxies {
		slotIdx := indexOffset + idx
		// Some subscriptions put sharing links directly in a YAML proxies
		// sequence. They are still nodes, not anonymous/unknown rows; parse
		// them through the same line parser while retaining their slot order.
		if text, ok := item.(string); ok && strings.TrimSpace(text) != "" {
			if parsed, err := parseLinesOrderPreserving([]byte(text), source); err == nil && len(parsed) > 0 {
				out = append(out, parsed...)
				continue
			}
		}
		m, ok := item.(map[string]any)
		if !ok || m == nil {
			out = append(out, NodeEntry{Source: source, Name: fmt.Sprintf("未命名节点-%d", slotIdx+1), Type: "unknown", ParseError: "节点配置格式不合法"})
			continue
		}
		cloned := maps.Clone(m)
		origName := strings.TrimSpace(toString(cloned["name"]))
		origType := strings.ToLower(strings.TrimSpace(toString(cloned["type"])))

		// 跳过策略组或路由动作（select/url-test/direct/reject 等）
		if _, isPolicy := nonProxyTypes[origType]; isPolicy {
			continue
		}

		if NormalizeNode(cloned) {
			out = append(out, mapToEntry(cloned, origName, source))
		} else {
			if origName == "" {
				origName = fmt.Sprintf("未命名节点-%d", slotIdx+1)
			}
			if origType == "" {
				origType = "unknown"
			}
			srv := formatHostPort(toString(m["server"]), toString(m["port"]))
			out = append(out, NodeEntry{
				Source:     source,
				Name:       origName,
				Type:       origType,
				Server:     srv,
				ParseError: "节点配置字段缺失或不合法",
			})
		}
	}
	return out
}
