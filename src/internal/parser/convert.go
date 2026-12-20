package parser

import (
	"bytes"
	"cmp"
	"fmt"
	"maps"
	"net/url"
	"slices"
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

// ConvertXrayOutbounds 转换完整 Xray/V2Ray JSON 中的 outbounds 数组
func ConvertXrayOutbounds(outbounds []any) []map[string]any {
	return convertXrayOutboundsAt(outbounds, 0)
}

func convertXrayOutboundsAt(outbounds []any, indexOffset int) []map[string]any {
	res := make([]map[string]any, 0, len(outbounds))
	for i, ob := range outbounds {
		slotIdx := indexOffset + i
		m, ok := ob.(map[string]any)
		if !ok {
			res = append(res, invalidOutbound(nil, "unknown", slotIdx))
			continue
		}
		typ := strings.ToLower(strField(m, "protocol"))
		switch typ {
		case "freedom", "blackhole", "dns", "loopback":
			continue
		}
		if node := convertXrayOutbound(m); node != nil {
			res = append(res, node)
		} else {
			if typ == "" {
				typ = "unknown"
			}
			res = append(res, invalidOutbound(m, typ, slotIdx))
		}
	}
	return res
}

func rawStrField(m map[string]any, key string) (string, bool) {
	v, ok := m[key]
	if !ok || v == nil {
		return "", false
	}
	if s, ok := v.(string); ok {
		return s, s != ""
	}
	s := toString(v)
	return s, s != ""
}

// convertXrayOutbound 将单个 Xray/V2Ray outbound 对象转换为 Clash 节点
func convertXrayOutbound(out map[string]any) map[string]any {
	protocol := strings.ToLower(strField(out, "protocol"))
	switch protocol {
	case "", "freedom", "blackhole", "dns", "loopback":
		return nil
	}

	settings, _ := out["settings"].(map[string]any)
	if settings == nil {
		return nil
	}

	name := cmp.Or(strField(out, "tag", "ps"), "xray-"+protocol)
	var node map[string]any

	switch protocol {
	case "vmess", "vless":
		vnext, _ := settings["vnext"].([]any)
		if len(vnext) == 0 {
			return nil
		}
		serverConf, ok := vnext[0].(map[string]any)
		if !ok {
			return nil
		}
		users, _ := serverConf["users"].([]any)
		if len(users) == 0 {
			return nil
		}
		userConf, ok := users[0].(map[string]any)
		if !ok {
			return nil
		}
		node = map[string]any{
			"name":   name,
			"type":   protocol,
			"server": strField(serverConf, "address"),
			"port":   ToIntPort(serverConf["port"]),
			"uuid":   strField(userConf, "id"),
		}
		if protocol == "vmess" {
			node["alterId"] = ToIntPort(userConf["alterId"])
			node["cipher"] = cmp.Or(strField(userConf, "security"), "auto")
		} else if flow := strField(userConf, "flow"); flow != "" {
			node["flow"] = flow
		}

	case "trojan", "shadowsocks", "socks", "http":
		servers, _ := settings["servers"].([]any)
		if len(servers) == 0 {
			return nil
		}
		srv, ok := servers[0].(map[string]any)
		if !ok {
			return nil
		}
		node = map[string]any{
			"name":   name,
			"server": strField(srv, "address"),
			"port":   ToIntPort(srv["port"]),
		}
		switch protocol {
		case "trojan":
			node["type"] = "trojan"
			if p, ok := rawStrField(srv, "password"); ok {
				node["password"] = p
			}
		case "shadowsocks":
			node["type"] = "ss"
			node["cipher"] = strField(srv, "method")
			if p, ok := rawStrField(srv, "password"); ok {
				node["password"] = p
			}
		case "socks":
			node["type"] = "socks5"
			if users, _ := srv["users"].([]any); len(users) > 0 {
				if u, ok := users[0].(map[string]any); ok {
					if un, ok := rawStrField(u, "user"); ok {
						node["username"] = un
					}
					if pw, ok := rawStrField(u, "pass"); ok {
						node["password"] = pw
					}
				}
			}
		case "http":
			node["type"] = "http"
			if users, _ := srv["users"].([]any); len(users) > 0 {
				if u, ok := users[0].(map[string]any); ok {
					if un, ok := rawStrField(u, "user"); ok {
						node["username"] = un
					}
					if pw, ok := rawStrField(u, "pass"); ok {
						node["password"] = pw
					}
				}
			}
		}

	case "wireguard":
		peers, _ := settings["peers"].([]any)
		if len(peers) == 0 {
			return nil
		}
		peer, ok := peers[0].(map[string]any)
		if !ok {
			return nil
		}
		host, port := SplitHostPortLoose(strField(peer, "endpoint"))
		node = map[string]any{
			"name":        name,
			"type":        "wireguard",
			"server":      host,
			"port":        ToIntPort(port),
			"private-key": strField(settings, "secretKey"),
			"public-key":  strField(peer, "publicKey"),
			"udp":         true,
		}
		if psk := strField(peer, "preSharedKey"); psk != "" {
			node["pre-shared-key"] = psk
		}
		if len(peers) >= 1 {
			var outPeers []any
			for _, rawPeer := range peers {
				pm, ok := rawPeer.(map[string]any)
				if !ok {
					continue
				}
				ph, pp := SplitHostPortLoose(strField(pm, "endpoint"))
				cp := map[string]any{}
				if ph != "" {
					cp["server"] = ph
				}
				if pi := ToIntPort(pp); pi > 0 {
					cp["port"] = pi
				}
				if pk := strField(pm, "publicKey", "public-key"); pk != "" {
					cp["public-key"] = pk
				}
				if psk := strField(pm, "preSharedKey", "pre-shared-key"); psk != "" {
					cp["pre-shared-key"] = psk
				}
				if aips, ok := pm["allowedIPs"]; ok {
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
				node["peers"] = outPeers
			}
		}
		if mtu := ToIntPort(settings["mtu"]); mtu > 0 {
			node["mtu"] = mtu
		}
		if addrs, ok := settings["address"].([]any); ok && len(addrs) > 0 {
			var ip4, ip6 string
			for _, a := range addrs {
				s, ok := a.(string)
				if !ok {
					continue
				}
				s = strings.TrimSpace(s)
				if s == "" {
					continue
				}
				if strings.Contains(s, ":") {
					if ip6 == "" {
						ip6 = s
					}
				} else if ip4 == "" {
					ip4 = s
				}
			}
			if ip4 != "" {
				node["ip"] = ip4
			}
			if ip6 != "" {
				node["ipv6"] = ip6
			}
		}
		if res, ok := settings["reserved"]; ok {
			node["reserved"] = res
		}

	default:
		return nil
	}

	// StreamSettings
	if stream, ok := out["streamSettings"].(map[string]any); ok {
		netType := strings.ToLower(strField(stream, "network"))
		if netType != "" {
			if netType == "splithttp" {
				netType = "xhttp"
			}
			node["network"] = netType
		}

		switch strings.ToLower(strField(stream, "security")) {
		case "tls":
			node["tls"] = true
			if tlsSet, ok := stream["tlsSettings"].(map[string]any); ok {
				if sni := strField(tlsSet, "serverName"); sni != "" {
					node["servername"] = sni
				}
				if _, hasInsec := tlsSet["allowInsecure"]; hasInsec {
					node["skip-cert-verify"] = ToBool(tlsSet["allowInsecure"])
				}
				if alpn, ok := tlsSet["alpn"].([]any); ok && len(alpn) > 0 {
					node["alpn"] = alpn
				}
				if fp := strField(tlsSet, "fingerprint"); fp != "" {
					node["client-fingerprint"] = fp
				}
				if ech := strField(tlsSet, "echConfigList"); ech != "" {
					setECHOptions(node, ech)
				}
			}
		case "reality":
			node["tls"] = true
			if realitySet, ok := stream["realitySettings"].(map[string]any); ok {
				if sni := strField(realitySet, "serverName"); sni != "" {
					node["servername"] = sni
				}
				node["reality-opts"] = map[string]any{
					"public-key": strField(realitySet, "publicKey"),
					"short-id":   extractShortID(realitySet["shortId"]),
				}
				if fp := strField(realitySet, "fingerprint"); fp != "" {
					node["client-fingerprint"] = fp
				}
			}
		}

		if wsSet, ok := stream["wsSettings"].(map[string]any); ok {
			wsOpts := map[string]any{"path": wsSet["path"]}
			if headers, ok := wsSet["headers"].(map[string]any); ok {
				wsOpts["headers"] = headers
			} else if host := strField(wsSet, "host"); host != "" {
				wsOpts["headers"] = map[string]any{"Host": host}
			}
			node["ws-opts"] = wsOpts
		}

		if grpcSet, ok := stream["grpcSettings"].(map[string]any); ok {
			node["grpc-opts"] = map[string]any{
				"grpc-service-name": grpcSet["serviceName"],
			}
		}

		if httpSet, ok := stream["httpSettings"].(map[string]any); ok {
			httpOpts := map[string]any{}
			if p := strField(httpSet, "path"); p != "" {
				httpOpts["path"] = []any{p}
			}
			if h, ok := httpSet["host"].([]any); ok && len(h) > 0 {
				httpOpts["headers"] = map[string]any{"Host": h}
			}
			if len(httpOpts) > 0 {
				node["http-opts"] = httpOpts
			}
		}

		if huSet, ok := stream["httpupgradeSettings"].(map[string]any); ok {
			node["httpupgrade-opts"] = map[string]any{
				"path": huSet["path"],
				"host": huSet["host"],
			}
		}

		xhttpSet, ok := stream["xhttpSettings"].(map[string]any)
		if !ok {
			xhttpSet, ok = stream["splithttpSettings"].(map[string]any)
		}
		if ok {
			xOpts := map[string]any{"path": "/"}
			if p := strField(xhttpSet, "path"); p != "" {
				xOpts["path"] = p
			}
			if h := strField(xhttpSet, "host"); h != "" {
				xOpts["host"] = h
			}
			if mode := strField(xhttpSet, "mode"); mode != "" {
				xOpts["mode"] = mode
			}
			if extra, ok := xhttpSet["extra"].(map[string]any); ok && len(extra) > 0 {
				applyXhttpExtraMap(xOpts, extra)
			} else {
				applyXhttpExtraMap(xOpts, xhttpSet)
			}
			node["xhttp-opts"] = xOpts
		}

		if tcpSet, ok := stream["tcpSettings"].(map[string]any); ok {
			if header, ok := tcpSet["header"].(map[string]any); ok && strField(header, "type") == "http" {
				tcpOpts := map[string]any{
					"header": map[string]any{"mode": "http"},
				}
				if req, ok := header["request"].(map[string]any); ok {
					if headers, ok := req["headers"].(map[string]any); ok {
						tcpOpts["header"].(map[string]any)["headers"] = headers
					}
				}
				node["tcp-opts"] = tcpOpts
			}
		}
	}

	if NormalizeNode(node) {
		return node
	}
	return nil
}

// ConvertProtocolMap 处理非标准 JSON ({"vless": [...], "hysteria": [...]})
func ConvertProtocolMap(con map[string]any) []map[string]any {
	var allLinks []string

	// 遍历 Map，查找已知协议。JSON 对象键顺序在解码为 map 时已丢失，
	// 按键排序保证输出顺序确定性（不随 Go map 随机迭代序变化）。
	keys := make([]string, 0, len(con))
	for key := range con {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	for _, key := range keys {
		val := con[key]
		keyLower := strings.ToLower(key)
		prefix, isKnown := protocolSchemes[keyLower]
		if !isKnown {
			continue
		}

		addItem := func(item string) {
			item = strings.TrimSpace(item)
			if item == "" {
				allLinks = append(allLinks, keyLower+"://")
				return
			}
			if strings.Contains(item, "://") {
				allLinks = append(allLinks, FixupProxyLink(item))
				return
			}
			host, port := SplitHostPortLoose(item)
			if host != "" && port != "" {
				allLinks = append(allLinks, prefix+formatHostPort(host, port))
				return
			}
			allLinks = append(allLinks, keyLower+"://")
		}

		// 手动类型断言，避免反射带来的额外开销
		switch v := val.(type) {
		case []string:
			for _, item := range v {
				addItem(item)
			}
		case []any:
			for _, s := range v {
				if str, ok := s.(string); ok {
					addItem(str)
				} else {
					allLinks = append(allLinks, keyLower+"://")
				}
			}
		}
	}

	if len(allLinks) == 0 {
		return nil
	}

	// 这里 subURL 传空即可，因为协议已经在 key 中确定并拼接好了
	nodes := ParseProxyLinksAndConvert(allLinks, "")
	return nodes
}

// stripInlineTrailingMeta 在不破坏 "#fragment" 的前提下，剥离 URI 主体部分尾部附带的注释（如 " | AL | 2631ms | 3d"）。
// 返回清洗后的链接，以及可选的附加元信息文本（用于默认命名）。
func stripInlineTrailingMeta(link string) (cleaned, meta string) {
	head, frag, hasFrag := strings.Cut(link, "#")
	idx := strings.IndexAny(head, " \t|")
	if idx <= 0 {
		return link, ""
	}
	cleaned = head[:idx]
	rest := strings.TrimSpace(strings.TrimLeft(head[idx:], " \t|"))
	if hasFrag && frag != "" {
		cleaned += "#" + frag
	}
	return cleaned, rest
}

// ParseProxyLinksAndConvert 统一处理链接列表
// 能够同时处理 WireGuard, SSR (手动解析) 和 V2Ray/Clash 支持的标准协议 (调用 Mihomo)
// subURL 用于在猜测协议时提供上下文 (例如文件名包含 socks5)
//
// 逐条按输入顺序处理并输出：含合法协议头的链接走 parseSingleURIOrderPreserving
// （失败时产出解析错误占位节点，保证 1:1 行位）；纯 host:port 在文件名暗示协议时
// 按该协议生成单节点，无协议时按 http(s)/socks5 三种常见协议展开（有意例外：
// 裸 IP 列表本身不带协议信息，交给后续连通性测试筛选；总数 >=10 万时只保留
// HTTPS 以防节点数膨胀）。不再做整批转换后拼接，避免混合输入时输出重排。
func ParseProxyLinksAndConvert(links []string, subURL string) []map[string]any {
	fileGuessedScheme := guessSchemeByURL(subURL)

	var nodes []map[string]any
	appendEntries := func(entries []NodeEntry) {
		for _, entry := range entries {
			if entry.ParseError != "" {
				nodes = append(nodes, map[string]any{"name": entry.Name, "type": entry.Type, "_node_checker_parse_error": entry.ParseError})
			} else if entry.RawConfig != nil {
				nodes = append(nodes, entry.RawConfig)
			}
		}
	}

	for _, raw := range links {
		link := strings.TrimSpace(raw)
		if link == "" || strings.HasPrefix(link, "#") || strings.HasPrefix(link, "//") {
			continue
		}

		// 1. 含合法协议头的标准/非标分享链接。
		// 必须先校验 scheme 前缀合法性，防止 "IP:Port | tag | https://..." 或 HTML/Markdown 文本
		// 在 stripInlineTrailingMeta 截断后导致 link[:schemeIdx] 切片越界 panic。
		if schemeIdx := strings.Index(link, "://"); schemeIdx > 0 && isValidSchemePrefix(link[:schemeIdx]) {
			scheme := strings.ToLower(link[:schemeIdx])
			if len(link) <= schemeIdx+3 {
				appendEntries([]NodeEntry{brokenURIEntry("", scheme, subURL, "节点链接格式解析失败")})
				continue
			}
			appendEntries(parseSingleURIOrderPreserving(link, scheme, subURL))
			continue
		}

		// 2. 处理纯 IP:Port 或域名:Port（同样兼容 "1.2.3.4:8080 | AL | 100ms"）
		if idx := strings.IndexAny(link, " \t|"); idx > 0 {
			link = link[:idx]
		}
		host, port := SplitHostPortLoose(link)
		if host == "" || port == "" || !isDigit(port) {
			continue
		}
		pNum, err := strconv.Atoi(port)
		if err != nil {
			continue
		}
		prefix, isKnown := protocolSchemes[fileGuessedScheme]
		switch {
		case isKnown:
			// 文件名暗示了明确的、非通用的代理协议 (如 vmess, ss, hysteria) 时，
			// 用该协议生成单节点；socks4 没有可用的链接形态支持，跳过。
			if fileGuessedScheme != "socks4" {
				appendEntries(parseSingleURIOrderPreserving(prefix+formatHostPort(host, port), fileGuessedScheme, subURL))
			}
		case fileGuessedScheme == "all":
			// 文件名未给出任何协议偏好，保持原有跳过行为。
			continue
		default:
			baseName := fmt.Sprintf("Auto-%s:%s", host, port)
			direct := []map[string]any{
				{"type": "http", "server": host, "port": pNum, "tls": true, "name": baseName + "-HTTPS"},
			}
			if len(links) < 100000 {
				direct = append(direct,
					map[string]any{"type": "http", "server": host, "port": pNum, "tls": false, "name": baseName + "-HTTP"},
					map[string]any{"type": "socks5", "server": host, "port": pNum, "name": baseName + "-SOCKS5"},
				)
			}
			for _, node := range direct {
				if NormalizeNode(node) {
					nodes = append(nodes, node)
				}
			}
		}
	}
	return nodes
}

// ParseWireGuardURI 解析 wireguard:// / wg:// 链接
func ParseWireGuardURI(link string) map[string]any {
	u, err := url.Parse(link)
	if err != nil {
		return nil
	}

	q := u.Query()
	// Base64 keys often appear unescaped in sharing URLs: Query converts '+' to space.
	for _, key := range []string{"privatekey", "private_key", "secretkey", "publickey", "public_key", "pub", "presharedkey", "pre_shared_key", "psk", "reserved"} {
		if values, ok := q[key]; ok {
			for i := range values {
				values[i] = strings.ReplaceAll(values[i], " ", "+")
			}
		}
	}
	privKey := ""
	if u.User != nil {
		privKey = u.User.Username()
	}
	if privKey == "" {
		privKey = cmp.Or(q.Get("privatekey"), q.Get("private_key"), q.Get("secretkey"))
	}

	node := map[string]any{
		"type":        "wireguard",
		"name":        cmp.Or(strings.TrimPrefix(u.Fragment, "#"), "wg-"+u.Hostname()),
		"server":      u.Hostname(),
		"port":        ToIntPort(u.Port()),
		"private-key": privKey,
		"udp":         true,
	}

	if pub := cmp.Or(q.Get("publickey"), q.Get("public_key"), q.Get("pub")); pub != "" {
		node["public-key"] = pub
	}
	if psk := cmp.Or(q.Get("presharedkey"), q.Get("pre_shared_key"), q.Get("psk")); psk != "" {
		node["pre-shared-key"] = psk
	}
	if mtu := q.Get("mtu"); mtu != "" {
		node["mtu"] = ToIntPort(mtu)
	}
	if addr := cmp.Or(q.Get("address"), q.Get("local_address")); addr != "" {
		for part := range strings.SplitSeq(addr, ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			if strings.Contains(part, ":") {
				if !strings.Contains(part, "/") {
					part += "/128"
				}
				if _, ok := node["ipv6"]; !ok {
					node["ipv6"] = part
				}
			} else {
				if !strings.Contains(part, "/") {
					part += "/32"
				}
				if _, ok := node["ip"]; !ok {
					node["ip"] = part
				}
			}
		}
	}

	if res := q.Get("reserved"); res != "" {
		var reserved []int
		if strings.Contains(res, ",") {
			for p := range strings.SplitSeq(res, ",") {
				if i, err := strconv.Atoi(strings.TrimSpace(p)); err == nil {
					reserved = append(reserved, i)
				}
			}
		} else if decoded, err := decodeBase64Bytes([]byte(res)); err == nil && len(decoded) == 3 {
			for _, b := range decoded {
				reserved = append(reserved, int(b))
			}
		} else if i, err := strconv.Atoi(strings.TrimSpace(res)); err == nil {
			reserved = append(reserved, i)
		}
		if len(reserved) > 0 {
			node["reserved"] = reserved
		}
	}
	if !NormalizeNode(node) {
		return nil
	}
	return node
}

// ParseSSRURI 解析 ssr:// 链接 (Base64解码 + 参数提取)
// SSR 字段按协议明确是 Base64，不使用整段订阅的长度启发式。
// 解码失败时保留原值，兼容非标准分享链接。
func decodeSSRField(value string) string {
	decoded, err := decodeBase64Bytes([]byte(value))
	if err != nil {
		return value
	}
	return string(decoded)
}

func ParseSSRURI(link string) map[string]any {
	content := link
	if len(link) >= 6 && strings.EqualFold(link[:6], "ssr://") {
		content = link[6:]
	}
	// 清理末尾可能的备注标记
	if idx := strings.Index(content, "#"); idx > 0 {
		content = content[:idx]
	}

	decoded := string(TryDecodeBase64([]byte(strings.TrimSpace(content))))
	parts := strings.SplitN(decoded, "/?", 2)

	// 格式: host:port:protocol:method:obfs:password_base64
	fields := strings.Split(parts[0], ":")
	if len(fields) < 6 {
		return nil
	}

	n := len(fields)
	node := map[string]any{
		"type":     "ssr", // 兼容性处理
		"server":   strings.Join(fields[:n-5], ":"),
		"port":     ToIntPort(fields[n-5]),
		"cipher":   fields[n-3],
		"password": decodeSSRField(fields[n-1]),
		"protocol": fields[n-4],
		"obfs":     fields[n-2],
	}

	if len(parts) > 1 {
		for pair := range strings.SplitSeq(parts[1], "&") {
			kv := strings.SplitN(pair, "=", 2)
			if len(kv) == 2 {
				val := decodeSSRField(kv[1])
				switch kv[0] {
				case "remarks":
					node["name"] = val
				case "obfsparam":
					node["obfs-param"] = val
				case "protoparam":
					node["protocol-param"] = val
				}
			}
		}
	}
	// 默认名称
	if node["name"] == nil || node["name"] == "" {
		node["name"] = "ssr-" + toString(node["server"])
	}
	if !NormalizeNode(node) {
		return nil
	}
	return node
}

// ConvertGeneralJSONArray 处理通用对象数组 (主要是 Shadowsocks 导出的配置文件)
// 兼容标准 Clash 节点对象、旧式 Shadowsocks (SIP008) 导出格式，以及 Xray Outbounds 数组
// 输入: [{"server": "...","server_port": 1234, ...}, {"type": "vmess", ...}]
func ConvertGeneralJSONArray(list []any) []map[string]any {
	var nodes []map[string]any

	for _, item := range list {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}

		// 1. Xray Outbound 格式 ("protocol" + "settings")
		if _, hasProto := m["protocol"]; hasProto {
			if _, hasType := m["type"]; !hasType {
				if node := convertXrayOutbound(m); node != nil {
					nodes = append(nodes, node)
				}
				continue
			}
		}

		// 2. 已经包含 "type" 字段：标准/Clash 节点
		if _, hasType := m["type"]; hasType {
			// 复制一份再改写：m 来自上游解析结果，直接在上面写 name 属于别名写入，
			// 一旦同一 map 被多处引用（例如 provider 展开）就会互相污染。
			node := maps.Clone(m)
			if name, ok := m["remarks"].(string); ok && name != "" && node["name"] == nil {
				node["name"] = name
			}
			if NormalizeNode(node) {
				nodes = append(nodes, node)
			}
			continue
		}

		// 3. 旧式 Shadowsocks (SIP008) 格式(无 type, 有 server_port 和 method)
		// 格式特征: server_port, method, password
		if _, hasPort := m["server_port"]; hasPort {
			if _, hasMethod := m["method"]; hasMethod {
				// 这是一个 Shadowsocks 节点
				node := map[string]any{
					"type":     "ss",
					"server":   m["server"],
					"port":     ToIntPort(m["server_port"]),
					"cipher":   m["method"], // method -> cipher
					"password": m["password"],
				}

				// 处理插件 (Simple-obfs / V2ray-plugin)，与 SIP008 主路径
				// 共用解析和明确失败占位，避免两种输入语义不同。
				if plugin := strField(m, "plugin"); plugin != "" {
					if !applySIP008PluginValue(node, plugin, m["plugin_opts"]) {
						node["_node_checker_parse_error"] = "不支持的 Shadowsocks 插件或无效插件选项"
					}
				}

				// 命名处理：remarks -> name
				if name, ok := m["remarks"].(string); ok && name != "" {
					node["name"] = name
				} else {
					node["name"] = fmt.Sprintf("ss-%v:%d", m["server"], ToIntPort(m["server_port"]))
				}

				if NormalizeNode(node) {
					nodes = append(nodes, node)
				}
			}
		}
	}
	return nodes
}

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

func isBracketKVKeyToken(s string) bool {
	if s == "" {
		return false
	}
	c := s[0]
	if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
		return false
	}
	for i := 1; i < len(s); i++ {
		c = s[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_') {
			return false
		}
	}
	return true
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
