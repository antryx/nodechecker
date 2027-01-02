package parser

import (
	"net/url"
	"strings"

	"github.com/goccy/go-json"
)

// buildXhttpOptsFromQuery 将 XHTTP/SplitHTTP 分享链接的 query 与 extra JSON 转为 Mihomo xhttp-opts
func buildXhttpOptsFromQuery(q url.Values) map[string]any {
	opts := make(map[string]any, 8)
	if p := q.Get("path"); p != "" {
		opts["path"] = p
	} else {
		opts["path"] = "/"
	}
	if h := q.Get("host"); h != "" {
		opts["host"] = h
	}
	if m := q.Get("mode"); m != "" {
		opts["mode"] = m
	}

	if extraStr := strings.TrimSpace(q.Get("extra")); extraStr != "" {
		var extra map[string]any
		if json.Unmarshal([]byte(extraStr), &extra) == nil && len(extra) > 0 {
			applyXhttpExtraMap(opts, extra)
		}
	}
	return opts
}

func applyXhttpExtraMap(opts, extra map[string]any) {
	if headers, ok := extra["headers"].(map[string]any); ok && len(headers) > 0 {
		opts["headers"] = headers
	}
	if v, ok := extra["noGRPCHeader"]; ok {
		opts["no-grpc-header"] = ToBool(v)
	}
	if pb := strField(extra, "xPaddingBytes", "x-padding-bytes"); pb != "" && pb != "0-0" {
		opts["x-padding-bytes"] = pb
	}
	if v, ok := extra["xPaddingObfsMode"]; ok {
		opts["x-padding-obfs-mode"] = ToBool(v)
	}
	if v := strField(extra, "xPaddingMethod"); v != "" {
		opts["x-padding-method"] = v
	}
	if v := strField(extra, "xPaddingPlacement"); v != "" {
		opts["x-padding-placement"] = v
	}
	if v := strField(extra, "xPaddingHeader"); v != "" {
		opts["x-padding-header"] = v
	}
	if v := strField(extra, "xPaddingKey"); v != "" {
		opts["x-padding-key"] = v
	}
	if v := strField(extra, "uplinkHTTPMethod"); v != "" {
		opts["uplink-http-method"] = v
	}
	if v := strField(extra, "scMaxEachPostBytes"); v != "" {
		opts["sc-max-each-post-bytes"] = v
	}
	if v := strField(extra, "scMinPostsIntervalMs"); v != "" {
		opts["sc-min-posts-interval-ms"] = v
	}

	if xmux, ok := extra["xmux"].(map[string]any); ok && len(xmux) > 0 {
		reuse := make(map[string]any, len(xmux))
		mapKey := func(src, dst string) {
			if val, exists := xmux[src]; exists && val != nil {
				reuse[dst] = val
			}
		}
		mapKey("maxConcurrency", "max-concurrency")
		mapKey("maxConnections", "max-connections")
		mapKey("cMaxReuseTimes", "c-max-reuse-times")
		mapKey("hMaxRequestTimes", "h-max-request-times")
		mapKey("hMaxReusableSecs", "h-max-reusable-secs")
		mapKey("hKeepAlivePeriod", "h-keep-alive-period")
		if len(reuse) > 0 {
			opts["reuse-settings"] = reuse
		}
	}

	if ds, ok := extra["downloadSettings"].(map[string]any); ok && len(ds) > 0 {
		if mds := convertXhttpDownloadSettings(ds); len(mds) > 0 {
			opts["download-settings"] = mds
		}
	}
}

func convertXhttpDownloadSettings(ds map[string]any) map[string]any {
	out := make(map[string]any, 8)
	if srv := strField(ds, "address", "server"); srv != "" {
		out["server"] = srv
	}
	if p := ToIntPort(ds["port"]); p > 0 {
		out["port"] = p
	}
	if p := strField(ds, "path"); p != "" {
		out["path"] = p
	}
	if h := strField(ds, "host"); h != "" {
		out["host"] = h
	}
	if headers, ok := ds["headers"].(map[string]any); ok && len(headers) > 0 {
		out["headers"] = headers
	}

	if xSet, ok := ds["xhttpSettings"].(map[string]any); ok {
		if p := strField(xSet, "path"); p != "" {
			out["path"] = p
		}
		if h := strField(xSet, "host"); h != "" {
			out["host"] = h
		}
		if headers, ok := xSet["headers"].(map[string]any); ok && len(headers) > 0 {
			out["headers"] = headers
		}
	}

	sec := strings.ToLower(strField(ds, "security"))
	if sec == "tls" || sec == "reality" || ToBool(ds["tls"]) {
		out["tls"] = true
	}
	if tlsSet, ok := ds["tlsSettings"].(map[string]any); ok {
		if sni := strField(tlsSet, "serverName"); sni != "" {
			out["servername"] = sni
		}
		if alpn, ok := tlsSet["alpn"].([]any); ok && len(alpn) > 0 {
			out["alpn"] = alpn
		}
		if _, has := tlsSet["allowInsecure"]; has {
			out["skip-cert-verify"] = ToBool(tlsSet["allowInsecure"])
		}
		if fp := strField(tlsSet, "fingerprint"); fp != "" {
			out["client-fingerprint"] = fp
		}
		if ech := strField(tlsSet, "echConfigList"); ech != "" {
			setECHOptions(out, ech)
		}
	}
	if realitySet, ok := ds["realitySettings"].(map[string]any); ok {
		if sni := strField(realitySet, "serverName"); sni != "" {
			out["servername"] = sni
		}
		out["reality-opts"] = map[string]any{
			"public-key": strField(realitySet, "publicKey"),
			"short-id":   extractShortID(realitySet["shortId"]),
		}
		if fp := strField(realitySet, "fingerprint"); fp != "" {
			out["client-fingerprint"] = fp
		}
	}
	if echOpts, ok := ds["echOpts"].(map[string]any); ok && len(echOpts) > 0 {
		out["ech-opts"] = echOpts
	}
	if alpn, ok := ds["alpn"].([]any); ok && len(alpn) > 0 {
		out["alpn"] = alpn
	}
	return out
}
