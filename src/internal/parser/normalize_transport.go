package parser

import (
	"strings"
)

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
