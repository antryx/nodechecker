package parser

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/antryx/nodechecker/internal/config"
)

func countValidEntries(entries []NodeEntry) (valid, invalid int) {
	for _, e := range entries {
		if e.ParseError == "" && e.RawConfig != nil {
			valid++
		} else {
			invalid++
		}
	}
	return valid, invalid
}

// isNonRetryableSubError 识别换 UA 或追加 flag=meta 也不可能恢复的确定性错误：
// 404/410/非法协议、永久性 DNS 错误（非超时/临时）、SSRF/内网拦截、前置代理配置错误与 HTTPS 降级重定向。
// 401/403/400/429/5xx/超时仍保留回退，兼容按 UA 放行的机场面板。
func isNonRetryableSubError(err error) bool {
	if err == nil {
		return false
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) && !dnsErr.Temporary() && !dnsErr.Timeout() {
		return true
	}
	var ce *proxyConnectStatusError
	if errors.As(err, &ce) {
		return !(ce.statusCode == http.StatusRequestTimeout || ce.statusCode == http.StatusTooManyRequests || ce.statusCode >= 500)
	}
	msg := err.Error()
	if msg == "HTTP 状态码 404" || msg == "HTTP 状态码 410" || msg == "仅支持 HTTP(S) 订阅地址" {
		return true
	}
	for _, marker := range []string{
		"解析到内网/保留地址",
		"含非公网 IP",
		"不支持前置代理",
		"sub_proxy ",
		"禁止从 HTTPS 降级到 HTTP",
	} {
		if strings.Contains(msg, marker) {
			return true
		}
	}
	return false
}

// MaxSubscriptionBytes 限制远程订阅与本地节点文件的最大读取字节数，防止异常大文件耗尽内存。
const MaxSubscriptionBytes = 64 * 1024 * 1024

func readLocalFileLimited(path string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if info, statErr := f.Stat(); statErr == nil {
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("仅支持读取普通文件")
		}
		if info.Size() > maxBytes {
			return nil, fmt.Errorf("本地文件超过 %d MiB 上限", maxBytes>>20)
		}
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("本地文件超过 %d MiB 上限", maxBytes>>20)
	}
	return data, nil
}

func appendFlagMetaURL(subURL string) (string, bool) {
	baseURL, frag, hasFrag := strings.Cut(subURL, "#")
	if _, queryStr, hasQ := strings.Cut(baseURL, "?"); hasQ {
		if vals, err := url.ParseQuery(queryStr); err == nil {
			if _, exists := vals["flag"]; exists {
				return "", false
			}
		} else {
			for pair := range strings.SplitSeq(queryStr, "&") {
				k, _, _ := strings.Cut(pair, "=")
				if k == "flag" {
					return "", false
				}
			}
		}
	}
	sep := "?"
	if strings.Contains(baseURL, "?") {
		sep = "&"
	}
	metaURL := baseURL + sep + "flag=meta"
	if hasFrag {
		metaURL += "#" + frag
	}
	return metaURL, true
}

const (
	maxProviderRequests   = 32
	maxProviderTotalBytes = 64 << 20
)

type providerBudget struct {
	mu         sync.Mutex
	timeout    time.Duration
	ctx        context.Context
	cancel     context.CancelFunc
	reqs       atomic.Int64
	totalBytes atomic.Int64
}

func providerBudgetDuration(timeoutSec int) time.Duration {
	if timeoutSec <= 0 {
		timeoutSec = 25
	} else if timeoutSec > 45 {
		timeoutSec = 45
	}
	sec := max(timeoutSec*2, 30)
	return time.Duration(sec) * time.Second
}

func newProviderBudget(cfg config.InputsConfig) (*providerBudget, context.CancelFunc) {
	b := &providerBudget{timeout: providerBudgetDuration(cfg.SubTimeoutSec)}
	cancel := func() {
		b.mu.Lock()
		c := b.cancel
		b.cancel = nil
		b.mu.Unlock()
		if c != nil {
			c()
		}
	}
	return b, cancel
}

func (b *providerBudget) ensureCtx() context.Context {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.ctx == nil {
		b.ctx, b.cancel = context.WithTimeout(context.Background(), b.timeout)
	}
	return b.ctx
}

type providerBudgetReader struct {
	r     io.Reader
	total *atomic.Int64
	limit int64
}

func (br *providerBudgetReader) Read(p []byte) (int, error) {
	n, err := br.r.Read(p)
	if n > 0 {
		if br.total.Add(int64(n)) > br.limit {
			return n, fmt.Errorf("provider 累计字节超过单来源上限（%d MiB）", br.limit>>20)
		}
	}
	return n, err
}

func (b *providerBudget) fetcher(cfg config.InputsConfig) func(string) ([]byte, error) {
	return func(providerURL string) ([]byte, error) {
		ctx := b.ensureCtx()
		if ctx.Err() != nil {
			return nil, fmt.Errorf("provider 展开总超时预算已耗尽")
		}
		if b.reqs.Add(1) > maxProviderRequests {
			return nil, fmt.Errorf("provider 请求数超过单来源上限（%d）", maxProviderRequests)
		}
		if b.totalBytes.Load() >= maxProviderTotalBytes {
			return nil, fmt.Errorf("provider 累计字节超过单来源上限（%d MiB）", maxProviderTotalBytes>>20)
		}
		return fetchProviderWithBudget(ctx, providerURL, cfg, &b.totalBytes, maxProviderTotalBytes)
	}
}

func fetchProviderWithContext(parentCtx context.Context, subURL string, cfg config.InputsConfig) ([]byte, error) {
	return fetchProviderWithBudget(parentCtx, subURL, cfg, nil, 0)
}

func fetchProviderWithBudget(parentCtx context.Context, subURL string, cfg config.InputsConfig, totalBytes *atomic.Int64, byteLimit int64) ([]byte, error) {
	if strings.TrimSpace(cfg.SubProxy) != "" {
		return nil, fmt.Errorf("自动展开 provider 不支持前置代理：无法验证最终拨号地址")
	}
	return fetchWithPolicyBudget(parentCtx, subURL, cfg.SubUserAgent, cfg.SubTimeoutSec, "", true, true, nil, totalBytes, byteLimit)
}

// ProbeResult 在线校验单个订阅（-validate -online）的结果
type ProbeResult struct {
	URL              string
	StatusCode       int
	Bytes            int
	Nodes            int
	ValidNodes       int
	InvalidNodes     int
	Err              error
	ProviderWarnings []string
}

// ProbeSubscription 按运行时策略拉取并解析订阅，返回最后一次尝试的 HTTP 状态码 / 字节数 / 节点数。
// 与正常流程共用同一套拉取策略（超时、前置代理、UA、内网防护），所以它的结论就是运行时会看到的结果。
func ProbeSubscription(subURL string, cfg config.InputsConfig) ProbeResult {
	u := EnsureScheme(strings.TrimSpace(subURL))
	res := ProbeResult{URL: u}
	budget, cancel := newProviderBudget(cfg)
	defer cancel()
	entries, err := loadFromRemoteURLStatus(u, cfg, budget.fetcher(cfg), &res)
	res.Nodes, res.Err = len(entries), err
	res.ValidNodes, res.InvalidNodes = countValidEntries(entries)
	if res.Err == nil && res.Nodes > 0 && res.ValidNodes == 0 {
		res.Err = fmt.Errorf("仅解析出 %d 条无效占位行，无可用节点", res.InvalidNodes)
	}
	return res
}

// fetchWithPolicyStatus 是唯一的订阅拉取入口；statusOut 非 nil 时回填 HTTP 状态码（-validate -online 用）。
// provider 为 true 时走「只许公网」的拨号策略（自动展开的 proxy-provider 永远不允许指内网）；
// 用户订阅则走 dialSubscriptionTarget——默认放行回环、拒绝私网/保留段，allowPrivate 可关闭该限制。
func fetchWithPolicyStatus(subURL, ua string, timeoutSec int, proxyStr string, provider, allowPrivate bool, statusOut *int) ([]byte, error) {
	return fetchWithPolicyContext(context.Background(), subURL, ua, timeoutSec, proxyStr, provider, allowPrivate, statusOut)
}

func fetchWithPolicyContext(parentCtx context.Context, subURL, ua string, timeoutSec int, proxyStr string, provider, allowPrivate bool, statusOut *int) ([]byte, error) {
	return fetchWithPolicyBudget(parentCtx, subURL, ua, timeoutSec, proxyStr, provider, allowPrivate, statusOut, nil, 0)
}

func fetchWithPolicyBudget(parentCtx context.Context, subURL, ua string, timeoutSec int, proxyStr string, provider, allowPrivate bool, statusOut *int, totalBytes *atomic.Int64, byteLimit int64) ([]byte, error) {
	if err := validateFetchURL(subURL); err != nil {
		return nil, err
	}
	if timeoutSec <= 0 {
		timeoutSec = 25
	} else if timeoutSec > config.MaxNodeTimeoutSec {
		timeoutSec = config.MaxNodeTimeoutSec
	}
	transport := &http.Transport{Proxy: nil}
	defer transport.CloseIdleConnections()
	var roundTripper http.RoundTripper = transport
	if provider {
		if strings.TrimSpace(proxyStr) != "" {
			return nil, fmt.Errorf("自动展开 provider 不支持前置代理：无法验证最终拨号地址")
		}
		transport.DialContext = dialPublicProvider
	} else if strings.TrimSpace(proxyStr) != "" {
		pURL, err := parseSubscriptionProxy(proxyStr)
		if err != nil {
			return nil, err
		}
		if allowPrivate {
			// Explicit opt-out: proxy resolves the destination as before.
			transport.Proxy = http.ProxyURL(pURL)
		} else {
			roundTripper = &pinnedSubscriptionProxy{proxy: pURL, lookup: net.DefaultResolver.LookupNetIP}
		}
	} else {
		transport.DialContext = dialSubscriptionTarget(allowPrivate)
	}

	client := &http.Client{
		Timeout:       time.Duration(timeoutSec) * time.Second,
		Transport:     roundTripper,
		CheckRedirect: checkSubscriptionRedirect,
	}

	if parentCtx == nil {
		parentCtx = context.Background()
	}
	ctx, cancel := context.WithTimeout(parentCtx, time.Duration(timeoutSec)*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, subURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", ua)
	req.Header.Set("Accept", "*/*")

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if statusOut != nil {
		*statusOut = resp.StatusCode
	}

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("HTTP 状态码 %d", resp.StatusCode)
	}

	// 限制最大 64MB 防止异常响应耗尽内存；provider 展开时边读边扣共享预算。
	var reader io.Reader = io.LimitReader(resp.Body, MaxSubscriptionBytes+1)
	if totalBytes != nil && byteLimit > 0 {
		reader = &providerBudgetReader{r: reader, total: totalBytes, limit: byteLimit}
	}
	data, err := io.ReadAll(reader)
	if err != nil {
		return nil, err
	}
	if len(data) > MaxSubscriptionBytes {
		return nil, fmt.Errorf("订阅内容超过 64 MiB 上限")
	}
	return data, nil
}

func checkSubscriptionRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return fmt.Errorf("订阅重定向次数过多")
	}
	if err := validateFetchURL(req.URL.String()); err != nil {
		return err
	}
	if len(via) > 0 && strings.EqualFold(via[len(via)-1].URL.Scheme, "https") && !strings.EqualFold(req.URL.Scheme, "https") {
		return fmt.Errorf("订阅重定向禁止从 HTTPS 降级到 HTTP")
	}
	// 剥离 Referer，防止带 token 的订阅地址通过重定向泄露给目标站或 CDN。
	req.Header.Del("Referer")
	return nil
}

func validateFetchURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return fmt.Errorf("仅支持 HTTP(S) 订阅地址")
	}
	return nil
}

// Reserved, documentation, benchmarking and transition networks that
// IsGlobalUnicast alone does not reject. Keep this list conservative: a
// subscription/provider fetch must never be used as a SSRF or privacy bypass.
// In particular, fec0::/10 (deprecated site-local) is still reported as global
// unicast by net/netip and must be listed explicitly.
var subscriptionBlockedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.31.196.0/24"),
	netip.MustParsePrefix("192.52.193.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("192.175.48.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("255.255.255.255/32"),
	netip.MustParsePrefix("::/128"),
	netip.MustParsePrefix("::1/128"),
	netip.MustParsePrefix("::ffff:0:0/96"),
	netip.MustParsePrefix("64:ff9b::/96"),
	netip.MustParsePrefix("64:ff9b:1::/48"),
	netip.MustParsePrefix("100::/64"),
	netip.MustParsePrefix("2001::/32"),
	netip.MustParsePrefix("2001:2::/48"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2001:10::/28"),
	netip.MustParsePrefix("2001:20::/28"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("3fff::/20"),
	netip.MustParsePrefix("fec0::/10"),
	netip.MustParsePrefix("ff00::/8"),
}

func isPublicProviderIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsMulticast() || ip.IsUnspecified() {
		return false
	}
	for _, prefix := range subscriptionBlockedPrefixes {
		if prefix.Contains(ip) {
			return false
		}
	}
	return true
}
func dialPublicProvider(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, err
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("provider 地址无可用 IP")
	}
	for _, ip := range ips {
		if !isPublicProviderIP(ip) {
			return nil, fmt.Errorf("provider 地址含非公网 IP，已拒绝")
		}
	}
	var dialer net.Dialer
	var last error
	for _, ip := range ips {
		conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if err == nil {
			return conn, nil
		}
		last = err
	}
	return nil, last
}

// isPublicOrLoopbackIP 判断订阅目标地址是否允许拨号：公网地址，或本机回环（127.0.0.1 / ::1）。
// 回环放行是为了兼容「订阅就放在本机面板上」（如 http://127.0.0.1:9090/sub），
// 回环允许访问本机服务，必须信任用户输入的订阅；链路本地、私网等地址默认拒绝。
func isPublicOrLoopbackIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.IsValid() && (ip.IsLoopback() || isPublicProviderIP(ip))
}

// dialSubscriptionTarget 返回用户订阅拉取用的拨号函数。allowPrivate 为 true 时退化为直连拨号
// （订阅确实放在局域网设备上的场景）；否则在拨号层做内网拦截——放在 dial 层而不是只查字符串，
// 才能同时覆盖 DNS 解析结果、域名重绑定和每一跳重定向。
func dialSubscriptionTarget(allowPrivate bool) func(ctx context.Context, network, address string) (net.Conn, error) {
	if allowPrivate {
		var d net.Dialer
		return d.DialContext
	}
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return nil, err
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("订阅地址无可用 IP")
		}
		for _, ip := range ips {
			if !isPublicOrLoopbackIP(ip) {
				return nil, fmt.Errorf("订阅地址 %s 解析到内网/保留地址 %s，已拒绝拉取（订阅确实在内网时可在配置里设 inputs.allow_private_hosts: true）", host, ip.Unmap().String())
			}
		}
		var dialer net.Dialer
		var last error
		for _, ip := range ips {
			conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			if err == nil {
				return conn, nil
			}
			last = err
		}
		return nil, last
	}
}
