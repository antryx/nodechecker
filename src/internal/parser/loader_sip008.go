package parser

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/goccy/go-json"
)

// parseSIP008Servers 解析 SIP008 标准 Shadowsocks JSON 格式
func parseSIP008Servers(servers []any, source string) []NodeEntry {
	return parseSIP008ServersAt(servers, source, 0)
}

func parseSIP008ServersAt(servers []any, source string, indexOffset int) []NodeEntry {
	var out []NodeEntry
	for idx, item := range servers {
		slotIdx := indexOffset + idx
		m, ok := item.(map[string]any)
		if !ok {
			out = append(out, NodeEntry{Source: source, Name: fmt.Sprintf("SIP008 第 %d 项", slotIdx+1), Type: "ss", ParseError: "SIP008 节点不是对象"})
			continue
		}
		srv := strings.TrimSpace(toString(m["server"]))
		port := ToIntPort(m["server_port"])
		if port == 0 {
			port = ToIntPort(m["port"])
		}
		cipher := strings.TrimSpace(toString(m["method"]))
		if cipher == "" {
			cipher = strings.TrimSpace(toString(m["encryption"]))
		}
		password := toString(m["password"])
		name := strings.TrimSpace(toString(m["remarks"]))
		if name == "" {
			name = strings.TrimSpace(toString(m["name"]))
		}
		if name == "" {
			name = fmt.Sprintf("SS-%s:%d", srv, port)
		}

		node := map[string]any{
			"name":     name,
			"type":     "ss",
			"server":   srv,
			"port":     port,
			"cipher":   cipher,
			"password": password,
			"udp":      true,
		}
		if plugin := strings.TrimSpace(toString(m["plugin"])); plugin != "" {
			if !applySIP008Plugin(node, plugin, toString(m["plugin_opts"])) {
				out = append(out, NodeEntry{Source: source, Name: name, Type: "ss", Server: formatHostPort(srv, fmt.Sprint(port)), ParseError: "不支持的 Shadowsocks 插件或无效插件选项"})
				continue
			}
		}
		if NormalizeNode(node) {
			out = append(out, mapToEntry(node, name, source))
		} else {
			out = append(out, NodeEntry{
				Source:     source,
				Name:       name,
				Type:       "ss",
				Server:     formatHostPort(srv, fmt.Sprint(port)),
				ParseError: fmt.Sprintf("SIP008 第 %d 项参数不完整", slotIdx+1),
			})
		}
	}
	return out
}

// applySIP008PluginValue accepts both SIP008's semicolon-separated string and
// Sing-Box's object form without passing an unparsed plugin through to Mihomo.
func applySIP008PluginValue(node map[string]any, plugin string, raw any) bool {
	var opts string
	switch value := raw.(type) {
	case nil:
	case string:
		opts = value
	case map[string]any:
		keys := make([]string, 0, len(value))
		for key := range value {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		parts := make([]string, 0, len(keys))
		for _, key := range keys {
			text, ok := sip008PluginScalar(value[key])
			if !ok || strings.TrimSpace(key) == "" {
				return false
			}
			parts = append(parts, strings.TrimSpace(key)+"="+text)
		}
		opts = strings.Join(parts, ";")
	case map[string]string:
		keys := make([]string, 0, len(value))
		for key := range value {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		parts := make([]string, 0, len(keys))
		for _, key := range keys {
			if strings.TrimSpace(key) == "" {
				return false
			}
			parts = append(parts, strings.TrimSpace(key)+"="+value[key])
		}
		opts = strings.Join(parts, ";")
	default:
		return false
	}
	return applySIP008Plugin(node, plugin, opts)
}

func sip008PluginScalar(value any) (string, bool) {
	switch v := value.(type) {
	case string:
		return v, true
	case bool:
		return strconv.FormatBool(v), true
	case int:
		return strconv.Itoa(v), true
	case int64:
		return strconv.FormatInt(v, 10), true
	case float64:
		return strconv.FormatFloat(v, 'f', -1, 64), true
	default:
		return "", false
	}
}

func applySIP008Plugin(node map[string]any, plugin, optsStr string) bool {
	pLower := strings.ToLower(plugin)
	opts := make(map[string]any)
	for _, part := range strings.Split(optsStr, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if k, v, ok := strings.Cut(part, "="); ok {
			opts[strings.TrimSpace(k)] = strings.TrimSpace(v)
		} else if part == "tls" {
			opts["tls"] = true
		}
	}

	switch {
	case pLower == "obfs" || pLower == "obfs-local" || pLower == "simple-obfs":
		node["plugin"] = "obfs"
		pOpts := make(map[string]any)
		if m, ok := opts["obfs"]; ok {
			pOpts["mode"] = m
		}
		if h, ok := opts["obfs-host"]; ok {
			pOpts["host"] = h
		}
		node["plugin-opts"] = pOpts
	case pLower == "v2ray-plugin":
		node["plugin"] = "v2ray-plugin"
		pOpts := map[string]any{"mode": "websocket"}
		if m, ok := opts["mode"]; ok {
			pOpts["mode"] = m
		}
		if value, ok := opts["tls"]; ok {
			switch v := value.(type) {
			case bool:
				pOpts["tls"] = v
			case string:
				enabled, err := strconv.ParseBool(v)
				if err != nil {
					return false
				}
				pOpts["tls"] = enabled
			default:
				return false
			}
		}
		if h, ok := opts["host"]; ok {
			pOpts["host"] = h
		}
		if p, ok := opts["path"]; ok {
			pOpts["path"] = p
		}
		node["plugin-opts"] = pOpts
	default:
		return false
	}
	return true
}

// parseSSDURI 解析 ssd:// (ShadowsocksD) 订阅
func parseSSDURI(raw, source string) []NodeEntry {
	payload := strings.TrimSpace(raw[6:])
	dec, err := decodeBase64Bytes([]byte(payload))
	if err != nil {
		return nil
	}
	var ssd struct {
		Airport    string            `json:"airport"`
		Port       int               `json:"port"`
		Encryption string            `json:"encryption"`
		Password   string            `json:"password"`
		Plugin     string            `json:"plugin"`
		PluginOpts string            `json:"plugin_options"`
		Servers    []json.RawMessage `json:"servers"`
	}
	if err := json.Unmarshal(dec, &ssd); err != nil || len(ssd.Servers) == 0 {
		return nil
	}

	var out []NodeEntry
	for idx, rawItem := range ssd.Servers {
		var s map[string]any
		if err := json.Unmarshal(rawItem, &s); err != nil || s == nil {
			out = append(out, NodeEntry{
				Source:     source,
				Name:       fmt.Sprintf("SSD 第 %d 项", idx+1),
				Type:       "ss",
				ParseError: "SSD 节点不是对象",
			})
			continue
		}
		srv := strings.TrimSpace(toString(s["server"]))
		port := ToIntPort(s["port"])
		if port == 0 {
			port = ssd.Port
		}
		cipher := strings.TrimSpace(toString(s["encryption"]))
		if cipher == "" {
			cipher = ssd.Encryption
		}
		pwd := toString(s["password"])
		if pwd == "" {
			pwd = ssd.Password
		}
		plugin := strings.TrimSpace(toString(s["plugin"]))
		if plugin == "" {
			plugin = ssd.Plugin
		}
		pluginOpts := toString(s["plugin_options"])
		if pluginOpts == "" {
			pluginOpts = ssd.PluginOpts
		}
		name := strings.TrimSpace(toString(s["remarks"]))
		if name == "" {
			name = fmt.Sprintf("%s-%s:%d", ssd.Airport, srv, port)
		}

		node := map[string]any{
			"name":     name,
			"type":     "ss",
			"server":   srv,
			"port":     port,
			"cipher":   cipher,
			"password": pwd,
			"udp":      true,
		}
		if plugin != "" && !applySIP008Plugin(node, plugin, pluginOpts) {
			out = append(out, NodeEntry{Source: source, Name: name, Type: "ss", Server: formatHostPort(srv, fmt.Sprint(port)), ParseError: "不支持的 Shadowsocks 插件或无效插件选项"})
			continue
		}
		if NormalizeNode(node) {
			out = append(out, mapToEntry(node, name, source))
		} else {
			out = append(out, NodeEntry{
				Source:     source,
				Name:       name,
				Type:       "ss",
				Server:     formatHostPort(srv, fmt.Sprint(port)),
				ParseError: "SSD 节点参数不完整",
			})
		}
	}
	return out
}
