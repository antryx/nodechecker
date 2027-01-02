package parser

import (
	"bytes"
	"cmp"
	"fmt"
	"strconv"
	"strings"

	"github.com/goccy/go-json"
)

// ParseSingBoxWithMetadata 解析带注释元数据的 Sing-Box / Xray 配置文件
// 支持 # 和 // 注释，兼容 outbounds 与 Sing-Box 1.11+ endpoints
func ParseSingBoxWithMetadata(data []byte) []map[string]any {
	hasOutbounds := bytes.Contains(data, []byte("outbounds"))
	hasEndpoints := bytes.Contains(data, []byte("endpoints"))
	if !hasOutbounds && !hasEndpoints {
		return nil
	}

	var cleanBuf bytes.Buffer
	cleanBuf.Grow(len(data))
	forEachLine(data, func(line []byte) bool {
		trimmed := bytes.TrimSpace(line)
		if bytes.HasPrefix(trimmed, []byte("#")) || bytes.HasPrefix(trimmed, []byte("//")) {
			return true
		}
		cleanBuf.Write(line)
		cleanBuf.WriteByte('\n')
		return true
	})

	cleanBytes := cleanBuf.Bytes()
	var config map[string]any
	trimmed := bytes.TrimSpace(cleanBytes)
	if len(trimmed) > 0 && trimmed[0] == '{' {
		if err := json.Unmarshal(trimmed, &config); err != nil {
			if err := safeYAMLUnmarshal(cleanBytes, &config); err != nil {
				return nil
			}
		}
	} else if err := safeYAMLUnmarshal(cleanBytes, &config); err != nil {
		return nil
	}

	var nodes []map[string]any
	if outbounds, ok := config["outbounds"].([]any); ok {
		if isXrayOutbounds(outbounds) {
			nodes = append(nodes, ConvertXrayOutbounds(outbounds)...)
		} else {
			nodes = append(nodes, ConvertSingBoxOutbounds(outbounds)...)
		}
	}
	if endpoints, ok := config["endpoints"].([]any); ok {
		nodes = append(nodes, ConvertSingBoxOutbounds(endpoints)...)
	}
	return nodes
}

// isXrayOutbounds 判断 outbounds 数组是否为 Xray/V2Ray 格式（含 "protocol" 字段）
func isXrayOutbounds(outbounds []any) bool {
	for _, ob := range outbounds {
		m, ok := ob.(map[string]any)
		if !ok {
			continue
		}
		if _, hasProto := m["protocol"]; hasProto {
			return true
		}
		if _, hasType := m["type"]; hasType {
			return false
		}
	}
	return false
}

// ConvertSingBoxOutbounds 将 Sing-Box 的 outbounds/endpoints 转换为 Clash 代理节点
func ConvertSingBoxOutbounds(outbounds []any) []map[string]any {
	return convertSingBoxOutboundsAt(outbounds, 0)
}

func convertSingBoxOutboundsAt(outbounds []any, indexOffset int) []map[string]any {
	res := make([]map[string]any, 0, len(outbounds))
	ignoredTypes := map[string]struct{}{
		"selector": {}, "urltest": {}, "direct": {}, "block": {}, "dns": {},
	}

	for i, ob := range outbounds {
		slotIdx := indexOffset + i
		m, ok := ob.(map[string]any)
		if !ok {
			res = append(res, invalidOutbound(nil, "unknown", slotIdx))
			continue
		}
		typ := strings.ToLower(strField(m, "type"))
		if typ == "" {
			res = append(res, invalidOutbound(m, "unknown", slotIdx))
			continue
		}
		if _, skip := ignoredTypes[typ]; skip {
			continue
		}

		conv := map[string]any{
			"server": strField(m, "server", "server_address"),
			"port":   ToIntPort(m["server_port"]),
			"name":   cmp.Or(strField(m, "tag"), typ),
		}

		switch typ {
		case "shadowsocks":
			conv["type"] = "ss"
			conv["cipher"] = m["method"]
			conv["password"] = m["password"]
			if plugin := strField(m, "plugin"); plugin != "" {
				if !applySIP008PluginValue(conv, plugin, m["plugin_opts"]) {
					conv["_node_checker_parse_error"] = "不支持的 Shadowsocks 插件或无效插件选项"
				}
			}

		case "socks":
			conv["type"] = "socks5"
			if u, ok := rawStrField(m, "username"); ok {
				conv["username"] = u
			}
			if p, ok := rawStrField(m, "password"); ok {
				conv["password"] = p
			}

		case "http":
			conv["type"] = "http"
			if u, ok := rawStrField(m, "username"); ok {
				conv["username"] = u
			}
			if p, ok := rawStrField(m, "password"); ok {
				conv["password"] = p
			}
			if path := strField(m, "path"); path != "" {
				conv["path"] = path
			}
			if headers, ok := m["headers"].(map[string]any); ok {
				conv["headers"] = headers
			}

		case "vmess":
			conv["type"] = "vmess"
			conv["uuid"] = m["uuid"]
			conv["alterId"] = ToIntPort(m["alter_id"])
			conv["cipher"] = cmp.Or(strField(m, "security"), "auto")
			if pe := strField(m, "packet_encoding"); pe != "" {
				conv["packet-encoding"] = pe
			}

		case "vless":
			conv["type"] = "vless"
			conv["uuid"] = m["uuid"]
			if flow := strField(m, "flow"); flow != "" {
				conv["flow"] = flow
			}
			if pe := strField(m, "packet_encoding"); pe != "" {
				conv["packet-encoding"] = pe
			}

		case "trojan":
			conv["type"] = "trojan"
			conv["password"] = m["password"]

		case "hysteria":
			conv["type"] = "hysteria"
			if auth := strField(m, "auth_str", "auth"); auth != "" {
				conv["auth-str"] = auth
			}
			if obfs := strField(m, "obfs"); obfs != "" {
				conv["obfs"] = obfs
			}
			if up, ok := m["up_mbps"]; ok {
				conv["up"] = up
			} else if up := strField(m, "up"); up != "" {
				conv["up"] = up
			}
			if down, ok := m["down_mbps"]; ok {
				conv["down"] = down
			} else if down := strField(m, "down"); down != "" {
				conv["down"] = down
			}

		case "hysteria2", "hy2":
			conv["type"] = "hysteria2"
			conv["password"] = m["password"]
			if obfs, ok := m["obfs"].(map[string]any); ok {
				if ot := strField(obfs, "type"); ot != "" {
					conv["obfs"] = ot
				}
				if op := strField(obfs, "password"); op != "" {
					conv["obfs-password"] = op
				}
			}
			if up, ok := m["up_mbps"]; ok {
				conv["up"] = up
			}
			if down, ok := m["down_mbps"]; ok {
				conv["down"] = down
			}
			if ports, ok := m["server_ports"]; ok {
				value, first := singBoxPortRanges(ports)
				if value == "" {
					res = append(res, invalidOutbound(m, typ, slotIdx))
					continue
				}
				conv["ports"] = value
				if ToIntPort(conv["port"]) == 0 {
					conv["port"] = first
				}
			}

		case "tuic":
			conv["type"] = "tuic"
			conv["uuid"] = m["uuid"]
			conv["password"] = m["password"]
			if cc := strField(m, "congestion_control", "congestion_controller"); cc != "" {
				conv["congestion-controller"] = cc
			}
			if urm := strField(m, "udp_relay_mode"); urm != "" {
				conv["udp-relay-mode"] = urm
			}
			if zrt, ok := m["zero_rtt_handshake"]; ok {
				conv["reduce-rtt"] = ToBool(zrt)
			}

		case "snell":
			conv["type"] = "snell"
			conv["psk"] = m["password"]
			conv["version"] = m["version"]
			if obfsOpts, ok := m["obfs_opts"].(map[string]any); ok {
				conv["obfs-opts"] = map[string]any{
					"mode": obfsOpts["mode"],
					"host": obfsOpts["host"],
				}
			}

		case "ssh":
			conv["type"] = "ssh"
			conv["username"] = cmp.Or(strField(m, "user"), "root")
			conv["password"] = m["password"]
			if pk := strField(m, "private_key"); pk != "" {
				conv["private-key"] = pk
				conv["private-key-passphrase"] = m["private_key_passphrase"]
			}
			if hostKey, ok := m["host_key"].([]any); ok {
				keys := make([]string, 0, len(hostKey))
				for _, k := range hostKey {
					if s, ok := k.(string); ok {
						keys = append(keys, s)
					}
				}
				conv["host-key"] = keys
			}

		case "anytls":
			conv["type"] = "anytls"
			conv["password"] = m["password"]
			conv["idle-session-check-interval"] = m["idle_session_check_interval"]
			conv["idle-session-timeout"] = m["idle_session_timeout"]
			conv["min-idle-session"] = m["min_idle_session"]

		case "mieru":
			conv["type"] = "mieru"
			conv["username"] = m["username"]
			conv["password"] = m["password"]
			conv["transport"] = m["transport"]
			if pr := strField(m, "port_range"); pr != "" {
				conv["port-range"] = pr
				delete(conv, "port") // Mihomo 规定 port 与 port-range 不可同时存在
			}
			if mp := strField(m, "multiplexing"); mp != "" {
				conv["multiplexing"] = mp
			}

		case "shadowtls":
			conv["type"] = "shadowtls"
			conv["password"] = m["password"]
			conv["version"] = m["version"]

		case "sudoku":
			conv["type"] = "sudoku"
			conv["password"] = m["password"]
			conv["key"] = cmp.Or(strField(m, "key"), strField(m, "password"))

		case "masque":
			conv["type"] = "masque"
			if u := strField(m, "url"); u != "" {
				conv["url"] = u
			}

		case "wireguard", "wg":
			conv["type"] = "wireguard"
			conv["private-key"] = m["private_key"]
			conv["public-key"] = m["peer_public_key"]
			conv["pre-shared-key"] = m["pre_shared_key"]
			if mtu, ok := m["mtu"]; ok {
				conv["mtu"] = mtu
			}
			if res, ok := m["reserved"]; ok {
				conv["reserved"] = res
			}
			if peers, ok := m["peers"].([]any); ok && len(peers) > 0 {
				if peer, ok := peers[0].(map[string]any); ok {
					if pk := strField(peer, "public_key"); pk != "" {
						conv["public-key"] = pk
					}
					if psk := strField(peer, "pre_shared_key"); psk != "" {
						conv["pre-shared-key"] = psk
					}
					if ep := strField(peer, "server", "address"); ep != "" {
						conv["server"] = ep
					}
					if pp := cmp.Or(ToIntPort(peer["server_port"]), ToIntPort(peer["port"])); pp > 0 {
						conv["port"] = pp
					}
					if res, ok := peer["reserved"]; ok {
						conv["reserved"] = res
					}
				}
				if len(peers) >= 1 {
					var outPeers []any
					for _, rawPeer := range peers {
						pm, ok := rawPeer.(map[string]any)
						if !ok {
							continue
						}
						cp := map[string]any{}
						if ep := strField(pm, "server", "address"); ep != "" {
							cp["server"] = ep
						}
						if pp := cmp.Or(ToIntPort(pm["server_port"]), ToIntPort(pm["port"])); pp > 0 {
							cp["port"] = pp
						}
						if pk := strField(pm, "public_key", "public-key"); pk != "" {
							cp["public-key"] = pk
						}
						if psk := strField(pm, "pre_shared_key", "pre-shared-key"); psk != "" {
							cp["pre-shared-key"] = psk
						}
						if aips, ok := pm["allowed_ips"]; ok {
							cp["allowed-ips"] = aips
						}
						if res, ok := pm["reserved"]; ok {
							cp["reserved"] = res
						}
						if len(cp) > 0 {
							outPeers = append(outPeers, cp)
						}
					}
					if len(outPeers) > 0 {
						conv["peers"] = outPeers
					}
				}
			}
			addrList, _ := m["local_address"].([]any)
			if len(addrList) == 0 {
				addrList, _ = m["address"].([]any)
			}
			if len(addrList) > 0 {
				var ip4, ip6 string
				for _, a := range addrList {
					if s, ok := a.(string); ok {
						if strings.Contains(s, ":") {
							if ip6 == "" {
								ip6 = s
							}
						} else if ip4 == "" {
							ip4 = s
						}
					}
				}
				if ip4 != "" {
					conv["ip"] = ip4
				}
				if ip6 != "" {
					conv["ipv6"] = ip6
				}
			}

		default:
			conv["type"] = typ
		}

		// 传输层处理
		if tr, ok := m["transport"].(map[string]any); ok {
			trType := strings.ToLower(strField(tr, "type"))
			switch trType {
			case "ws":
				conv["network"] = "ws"
				wsOpts := map[string]any{"path": tr["path"], "headers": tr["headers"]}
				if med := ToIntPort(tr["max_early_data"]); med > 0 {
					wsOpts["max-early-data"] = med
				}
				if edhn := strField(tr, "early_data_header_name"); edhn != "" {
					wsOpts["early-data-header-name"] = edhn
				}
				conv["ws-opts"] = wsOpts
			case "grpc":
				conv["network"] = "grpc"
				conv["grpc-opts"] = map[string]any{
					"grpc-service-name": strField(tr, "service_name", "serviceName"),
				}
			case "http":
				conv["network"] = "http"
				httpOpts := make(map[string]any, 3)
				if path := tr["path"]; path != nil {
					httpOpts["path"] = []any{path}
				}
				if method := strField(tr, "method"); method != "" {
					httpOpts["method"] = method
				}
				if host := tr["host"]; host != nil {
					httpOpts["headers"] = map[string]any{"Host": host}
				}
				if len(httpOpts) > 0 {
					conv["http-opts"] = httpOpts
				}
			case "httpupgrade":
				conv["network"] = "httpupgrade"
				conv["httpupgrade-opts"] = map[string]any{
					"path": tr["path"],
					"host": tr["host"],
				}
			case "xhttp", "splithttp":
				conv["network"] = "xhttp"
				xOpts := map[string]any{}
				if p := strField(tr, "path"); p != "" {
					xOpts["path"] = p
				}
				if h := strField(tr, "host"); h != "" {
					xOpts["host"] = h
				}
				if mode := strField(tr, "mode"); mode != "" {
					xOpts["mode"] = mode
				}
				conv["xhttp-opts"] = xOpts
			}
		}

		// TLS 处理：显式 enabled:false 时不启用 TLS
		if tlsMap, ok := m["tls"].(map[string]any); ok {
			enabled := true
			if en, hasEn := tlsMap["enabled"]; hasEn {
				enabled = ToBool(en)
				if !enabled {
					// Preserve an explicit false so NormalizeNode's protocol/port defaults
					// cannot silently turn TLS back on.
					conv["tls"] = false
				}
			}
			if enabled {
				conv["tls"] = true
				if sni := strField(tlsMap, "server_name"); sni != "" {
					conv["servername"] = sni
				}
				if _, hasInsec := tlsMap["insecure"]; hasInsec {
					conv["skip-cert-verify"] = tlsMap["insecure"]
				}
				if alpn, ok := tlsMap["alpn"].([]any); ok && len(alpn) > 0 {
					conv["alpn"] = alpn
				}
				if utls, ok := tlsMap["utls"].(map[string]any); ok {
					if fp := strField(utls, "fingerprint"); fp != "" {
						conv["client-fingerprint"] = fp
					}
				}
				if reality, ok := tlsMap["reality"].(map[string]any); ok && ToBool(reality["enabled"]) {
					conv["reality-opts"] = map[string]any{
						"public-key": reality["public_key"],
						"short-id":   extractShortID(reality["short_id"]),
					}
				}
				if ech, ok := tlsMap["ech"].(map[string]any); ok && ToBool(ech["enabled"]) {
					echOpts := map[string]any{"enable": true}
					if cfg := singBoxECHConfig(ech["config"]); cfg != "" {
						echOpts["config"] = cfg
					}
					if qsn := strField(ech, "query_server_name"); qsn != "" {
						echOpts["query-server-name"] = qsn
					}
					conv["ech-opts"] = echOpts
				}
			}
		}

		if NormalizeNode(conv) {
			res = append(res, conv)
		} else {
			res = append(res, invalidOutbound(m, typ, slotIdx))
		}
	}
	return res
}

// singBoxPortRanges 转换 Listable 端口及冒号范围到 Mihomo 的逗号/连字符格式。
func singBoxPortRanges(value any) (string, int) {
	var parts []string
	switch v := value.(type) {
	case []any:
		for _, x := range v {
			parts = append(parts, fmt.Sprint(x))
		}
	case []string:
		parts = append(parts, v...)
	case string:
		parts = strings.Split(v, ",")
	default:
		return "", 0
	}
	var result []string
	first := 0
	for _, item := range parts {
		item = strings.TrimSpace(strings.ReplaceAll(item, ":", "-"))
		bounds := strings.Split(item, "-")
		if len(bounds) > 2 || bounds[0] == "" {
			return "", 0
		}
		lo, err := strconv.Atoi(bounds[0])
		if err != nil || lo < 1 || lo > 65535 {
			return "", 0
		}
		if len(bounds) == 2 {
			hi, err := strconv.Atoi(bounds[1])
			if err != nil || hi < lo || hi > 65535 {
				return "", 0
			}
		}
		if first == 0 {
			first = lo
		}
		result = append(result, item)
	}
	return strings.Join(result, ","), first
}

func invalidOutbound(m map[string]any, typ string, i int) map[string]any {
	name := strField(m, "tag", "name", "ps")
	if name == "" {
		name = fmt.Sprintf("未命名节点-%d", i+1)
	}
	return map[string]any{"name": name, "type": typ, "_node_checker_parse_error": "节点配置字段缺失或不合法"}
}
