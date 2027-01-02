package tester

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"github.com/antryx/nodechecker/internal/config"
	"github.com/antryx/nodechecker/internal/proxyclient"
	"github.com/antryx/nodechecker/internal/unlock"
	"github.com/goccy/go-json"
)

// stage1Detail 阶段 1 的诊断明细：失败原因 + 冷启动分段耗时（有数据时才附上）
func stage1Detail(rep *NodeReport) string {
	detail := rep.ErrorMsg
	if rep.rawErr != "" {
		if detail != "" {
			detail += "｜"
		}
		detail += "原始错误 " + rep.rawErr
	}
	if rep.fallbackNote != "" {
		if detail != "" {
			detail += "｜"
		}
		detail += rep.fallbackNote
	}
	t := rep.ColdTiming
	if t.TunnelMs <= 0 && t.TLSMs <= 0 && t.FirstByteMs <= 0 {
		return detail
	}
	tunnel := fmt.Sprintf("%.0f", t.TunnelMs)
	if t.ConnectMs > 0 {
		tunnel += fmt.Sprintf("（其中 TCP 连接 %.0f）", t.ConnectMs)
	}
	segments := fmt.Sprintf("TTFB %.0fms = 隧道建立 %s + TLS %.0f + 首包 %.0f", rep.TTFBMs, tunnel, t.TLSMs, t.FirstByteMs)
	if detail != "" {
		return detail + "｜" + segments
	}
	return segments
}

func stripHTTPURLs(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		rest := s[i:]
		low := strings.ToLower(rest)
		if strings.HasPrefix(low, "http://") || strings.HasPrefix(low, "https://") {
			j := i
			for j < len(s) && s[j] != ' ' && s[j] != '\t' && s[j] != '\n' && s[j] != '\r' && s[j] != '"' && s[j] != '\'' && s[j] != ')' && s[j] != ']' {
				j++
			}
			i = j
			continue
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

// classifyRequestError 把 net/http 的底层错误归类为稳定枚举并翻译成中文，便于在诊断日志里快速定位。
// 分类与文案由同一次判断产出，避免「改文案 → 分类失效」。
func classifyRequestError(err error) (FailureReason, string) {
	if err == nil {
		return ReasonNone, ""
	}
	target := err
	var ue *url.Error
	if errors.As(err, &ue) && ue.Err != nil {
		target = ue.Err
	}
	lower := strings.ToLower(stripHTTPURLs(target.Error()))
	switch {
	case (strings.Contains(lower, "quic") || strings.Contains(lower, "no recent network activity")) &&
		(strings.Contains(lower, "context deadline exceeded") || strings.Contains(lower, "timeout")):
		// QUIC 栈的超时文案天然带 timeout/deadline（如 quic-go 的
		// "timeout: no recent network activity"），必须赶在通用超时判断之前，
		// 否则后面的 QUIC 分支不可达，QUIC 节点会被误报成普通连接超时。
		// 不带超时字样的 QUIC 证书错误仍走后面的 TLS 判断。
		return ReasonQUIC, "QUIC 连接失败或超时（可能 UDP 被阻断）"
	case strings.Contains(lower, "context deadline exceeded"), strings.Contains(lower, "timeout"), strings.Contains(lower, "i/o timeout"):
		return ReasonTimeout, "连接超时（可能端口被墙 / 节点不可达）"
	case strings.Contains(lower, "connection refused"):
		return ReasonRefused, "连接被拒绝（服务端未监听该端口）"
	case strings.Contains(lower, "connection reset"):
		return ReasonReset, "连接被重置（可能被中间设备阻断）"
	case strings.Contains(lower, "no such host"), strings.Contains(lower, "dns resolve failed"), strings.Contains(lower, "couldn't find ip"):
		return ReasonDNS, "域名解析失败（DNS 无结果）"
	case strings.Contains(lower, "tls"), strings.Contains(lower, "x509"), strings.Contains(lower, "handshake"), strings.Contains(lower, "certificate"), strings.Contains(lower, "fingerprint"), strings.Contains(lower, "crypto_error"):
		return ReasonTLS, "TLS/握手失败（证书或 SNI 不匹配）"
	case strings.Contains(lower, "quic"), strings.Contains(lower, "no recent network activity"):
		return ReasonQUIC, "QUIC 连接失败或超时（可能 UDP 被阻断）"
	case strings.Contains(lower, "unexpected eof"), strings.Contains(lower, "eof"):
		return ReasonClosed, "连接被对端提前关闭（协议或密码不匹配）"
	case strings.Contains(lower, "authentication"),
		strings.Contains(lower, "unauthorized"),
		strings.Contains(lower, "invalid password"),
		strings.Contains(lower, "need auth"),
		strings.Contains(lower, "auth error"),
		strings.Contains(lower, "auth failed"),
		strings.Contains(lower, "auth_error"),
		strings.Contains(lower, "proxy auth"),
		strings.Contains(lower, "407 proxy"),
		strings.Contains(lower, "http 407"),
		strings.Contains(lower, "status 407"):
		return ReasonAuth, msgProxyAuth
	}
	if target != err {
		return ReasonOther, "请求失败: " + target.Error()
	}
	return ReasonOther, "请求失败: " + err.Error()
}

func sanitizeServerFromError(msg, server string) string {
	msg = strings.TrimSpace(msg)
	server = strings.TrimSpace(server)
	if msg == "" || server == "" {
		return msg
	}
	msg = strings.ReplaceAll(msg, server, "[入口已隐藏]")
	if host, _, err := net.SplitHostPort(server); err == nil {
		host = strings.TrimSpace(host)
		if len(host) >= 4 {
			msg = strings.ReplaceAll(msg, host, "[入口已隐藏]")
		}
	}
	return msg
}

func isValidISO2Country(cc string) bool {
	return unlock.IsValidISO2Country(cc)
}

// detectLandingGeo 多源探测节点落地出口 IP 与 ISO-2 地区码。
// 单源超时取 latency.timeout_ms，总预算取单源的 4 倍（最多 4 个源依次回退），并夹在 [2s, 10s]：
// 让「把 latency.timeout_ms 调小以快速排空死节点」或「调大以适配慢落地」都真的生效。
func (r *Runner) detectLandingGeo(ctx context.Context, pClient *proxyclient.Client) (ip, country string) {
	perReq := 4 * time.Second
	if r.cfg != nil && r.cfg.Latency.TimeoutMS > 0 {
		perReq = config.LatencyTimeoutDuration(r.cfg.Latency.TimeoutMS)
	}
	// detectLandingGeo 的总预算最大只有 10 秒；先夹紧单次请求，避免
	// perReq*4 在异常超大 timeout_ms 下溢出。
	perReq = min(perReq, 10*time.Second)
	total := min(max(perReq*4, 2*time.Second), 10*time.Second)
	geoCtx, cancel := context.WithTimeout(ctx, total)
	defer cancel()
	cli := pClient.HTTPClient(perReq, 3)
	// IP 与地区必须来自同一个响应，并校验 IP 与 ISO-2 地区码合法性；部分结果只用于保留合法 IP，不拼接其他出口。
	accept := func(candidateIP, candidateCountry string) bool {
		candidateIP = strings.TrimSpace(candidateIP)
		if parsed, err := netip.ParseAddr(candidateIP); err == nil {
			candidateIP = parsed.Unmap().String()
		} else {
			candidateIP = ""
		}
		candidateCountry = strings.ToUpper(strings.TrimSpace(candidateCountry))
		if !isValidISO2Country(candidateCountry) {
			candidateCountry = ""
		}
		if candidateIP != "" && candidateCountry != "" {
			ip, country = candidateIP, candidateCountry
			return true
		}
		if ip == "" && candidateIP != "" {
			ip = candidateIP
		}
		return false
	}
	for _, u := range []string{"https://cp.cloudflare.com/cdn-cgi/trace", "https://www.cloudflare.com/cdn-cgi/trace"} {
		if geoCtx.Err() != nil {
			return ip, country
		}
		req, err := http.NewRequestWithContext(geoCtx, http.MethodGet, u, nil)
		if err != nil {
			continue
		}
		resp, err := cli.Do(req)
		if err != nil {
			continue
		}
		data, readErr := io.ReadAll(io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		// 读失败时 data 可能是半截，按「本来源无效」跳过，避免把截断内容当完整响应解析
		if readErr != nil || resp.StatusCode != http.StatusOK {
			continue
		}
		var candidateIP, candidateCountry string
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if v, ok := strings.CutPrefix(line, "ip="); ok {
				candidateIP = v
			}
			if v, ok := strings.CutPrefix(line, "loc="); ok {
				candidateCountry = v
			}
		}
		if accept(candidateIP, candidateCountry) {
			return ip, country
		}
	}
	if geoCtx.Err() != nil {
		return ip, country
	}
	if req, err := http.NewRequestWithContext(geoCtx, http.MethodGet, "https://api.ip.sb/geoip", nil); err == nil {
		req.Header.Set("User-Agent", "Mozilla/5.0")
		if resp, err := cli.Do(req); err == nil {
			data, readErr := io.ReadAll(io.LimitReader(resp.Body, 8192))
			_ = resp.Body.Close()
			var res struct {
				IP      string `json:"ip"`
				Country string `json:"country_code"`
			}
			if readErr == nil && resp.StatusCode == http.StatusOK && json.Unmarshal(data, &res) == nil && accept(res.IP, res.Country) {
				return ip, country
			}
		}
	}
	if geoCtx.Err() != nil {
		return ip, country
	}
	// HTTPS 备用源只用于获取同一响应中的 IP 和国家；不推断托管/代理属性。
	if req, err := http.NewRequestWithContext(geoCtx, http.MethodGet, "https://ipwho.is/", nil); err == nil {
		if resp, err := cli.Do(req); err == nil {
			data, readErr := io.ReadAll(io.LimitReader(resp.Body, 8192))
			_ = resp.Body.Close()
			var res struct {
				Success bool   `json:"success"`
				Country string `json:"country_code"`
				IP      string `json:"ip"`
			}
			if readErr == nil && resp.StatusCode == http.StatusOK && json.Unmarshal(data, &res) == nil && res.Success && accept(res.IP, res.Country) {
				return ip, country
			}
		}
	}
	return ip, country
}
