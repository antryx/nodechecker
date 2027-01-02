package parser

import (
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"net/url"
	"strings"
)

const unsupportedECHResolverMessage = "不支持的 ECH resolver（Unsupported format）：Mihomo v1.19.35 不支持自定义 DoH resolver，请改为静态 Base64 ECH ConfigList"

// parseECHParam 将 URI 的 ech= 或 Xray echConfigList 转换为 Mihomo 的 ech-opts。
// 不支持的 resolver 返回 nil；生产路径应使用 parseECHParamChecked，避免静默降级为系统 DNS。
func parseECHParam(raw string) map[string]any {
	opts, _ := parseECHParamChecked(raw)
	return opts
}

func parseECHParamChecked(raw string) (map[string]any, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" || strings.EqualFold(raw, "false") || raw == "0" {
		return nil, nil
	}
	if strings.EqualFold(raw, "true") || raw == "1" {
		return map[string]any{"enable": true}, nil
	}
	// Xray DNS 格式: "<query-domain>+<doh-or-dns-url>"。当前 Mihomo
	// 的 ECHOptions 只有 enable/config/query-server-name，无法表达 resolver，
	// 因此必须明确拒绝，不能只保留 query-server-name 后静默改用系统 DNS。
	if domain, resolver, ok := strings.Cut(raw, "+"); ok && strings.Contains(resolver, "://") {
		_ = domain
		return nil, fmt.Errorf("%s", unsupportedECHResolverMessage)
	}
	// 纯 DoH/DNS URL 同样无法由当前 ECHOptions表达，不能静默回退。
	if strings.Contains(raw, "://") {
		return nil, fmt.Errorf("%s", unsupportedECHResolverMessage)
	}
	// 静态 Base64 ECHConfigList 是 Mihomo 明确支持的格式。
	return map[string]any{
		"enable": true,
		"config": raw,
	}, nil
}

// echURIParseError 在 Mihomo 转换前检查 URI 的 ech 参数。这样 unsupported
// resolver 会成为保留该节点槽位的 ParseError，而不是被转换器静默丢弃。
func echURIParseError(rawLink string) error {
	u, err := url.Parse(rawLink)
	if err != nil {
		return nil
	}
	raw := rawQueryParamPathUnescaped(u.RawQuery, "ech")
	if raw == "" {
		return nil
	}
	_, err = parseECHParamChecked(raw)
	return err
}

// setECHOptions 在结构化配置转换时保留 unsupported 错误，而不是让后续
// Mihomo decoder 忽略未知字段并继续连接。
func setECHOptions(node map[string]any, raw string) {
	opts, err := parseECHParamChecked(raw)
	if err != nil {
		node["_node_checker_parse_error"] = err.Error()
		return
	}
	if opts != nil {
		node["ech-opts"] = opts
	}
}

// echOptionsMapParseError 检查已经转换成节点结构的 ECH options。URI 的 ech=
// 已在 parseSingleURIOrderPreserving 前检查，但 Clash/Xray/Sing-Box 等结构化
// 输入也可能直接携带 ech-opts/echOpts；递归检查可以覆盖 XHTTP download-settings
// 等嵌套位置，避免 Mihomo 忽略 doh-url 等字段后静默改用系统 DNS。
// Mihomo v1.19.35 的 ECHOptions 只接受这三个字段。
func echOptionsMapParseError(value any) error {
	return findUnsupportedECHOptions(value, 0)
}

func findUnsupportedECHOptions(value any, depth int) error {
	if depth > 32 {
		return nil
	}
	switch node := value.(type) {
	case map[string]any:
		for _, key := range []string{"ech-opts", "echOpts"} {
			raw, exists := node[key]
			if !exists || raw == nil {
				continue
			}
			opts, ok := raw.(map[string]any)
			if !ok {
				return fmt.Errorf("%s", unsupportedECHResolverMessage)
			}
			for option := range opts {
				switch option {
				case "enable", "config", "query-server-name":
					continue
				}
				return fmt.Errorf("%s", unsupportedECHResolverMessage)
			}
		}
		for _, child := range node {
			if err := findUnsupportedECHOptions(child, depth+1); err != nil {
				return err
			}
		}
	case []any:
		for _, child := range node {
			if err := findUnsupportedECHOptions(child, depth+1); err != nil {
				return err
			}
		}
	case []map[string]any:
		for _, child := range node {
			if err := findUnsupportedECHOptions(child, depth+1); err != nil {
				return err
			}
		}
	}
	return nil
}

// sing-box 的 ECH config 支持 PEM 文本或分行数组；Mihomo 接受 Base64 DER。
func singBoxECHConfig(value any) string {
	var text string
	switch v := value.(type) {
	case string:
		text = v
	case []any:
		var lines []string
		for _, item := range v {
			if s, ok := item.(string); ok {
				lines = append(lines, s)
			}
		}
		text = strings.Join(lines, "\n")
	case []string:
		text = strings.Join(v, "\n")
	}
	text = strings.TrimSpace(text)
	if block, _ := pem.Decode([]byte(text)); block != nil {
		return base64.StdEncoding.EncodeToString(block.Bytes)
	}
	return text
}
