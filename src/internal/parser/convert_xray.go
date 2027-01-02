package parser

import (
	"cmp"
	"strings"
)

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
