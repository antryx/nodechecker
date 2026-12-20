// Package preflight 在正式测速前对节点服务器域名做可达性预检。
//
// 机场 / CDN 域名通常解析出多个 IP，其中部分 IP 可能被封锁。Mihomo 每次拨号会在这些 IP 中
// 随机选一个，拿到坏 IP 的节点就会以「连接超时」失败——同一台服务器的结果全凭运气。
// 预检对每个域名最多 16 个采样 IP 逐个 TCP 探测，只把所有相关端口均可达的 IP 写入全局 hosts
// （resolver.DefaultHosts，解析优先级高于 DNS），让本次运行中的所有拨号都只解析到可达 IP。
//
// 预检不改变节点数量与顺序：它只作用于「服务器域名」这一维度，输出仍严格 1:1。
// UDP 协议不参与 TCP 预检；与 UDP 节点共用的域名也不钉住，以免影响 UDP 拨号。
// 预检自身失败（DNS 全部无应答、超出预算、被取消）只会导致不钉 IP，节点检测按原逻辑进行。
package preflight

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/metacubex/mihomo/component/resolver"

	"github.com/antryx/nodechecker/internal/config"
	"github.com/antryx/nodechecker/internal/parser"
)

const (
	probeTimeout    = 2 * time.Second  // 单个 IP:port 的 TCP 探测超时
	resolveTimeout  = 3 * time.Second  // 单个 DNS 查询超时
	overallBudget   = 20 * time.Second // 整体预算：预检不应显著拖慢启动
	maxHostWorkers  = 16               // 同时预检的域名数
	maxProbeWorkers = 64               // 同时进行的 TCP 探测数
	maxIPsPerHost   = 16               // 每个域名最多探测的 IP 数，防止 CDN 域名返回几十个地址
)

// Options 预检参数。
type Options struct {
	// DNSServers 额外采样的上游 DNS（network.dns_servers），只接受 IP[:port] 形式，
	// DoH / DoT URL 会被忽略。仅当全部有效配置都是普通 DNS 时才使用系统解析器采样。
	DNSServers []string
	// EnableIPv6 为 false 时忽略 AAAA 结果，只探测 IPv4。
	EnableIPv6 bool
}

// Result 预检结果摘要。
type Result struct {
	// Hosts 参与预检的域名数（server 为 IP 字面量、缺少端口或解析失败的节点不计入）。
	Hosts int
	// Pinned 成功把可达 IP 钉进 Mihomo hosts 的域名数。
	Pinned int
	// Unreachable 所有已完成探测均不可达的域名（按字母序）。
	Unreachable []string
	// NoCommon 不存在所有端口均可达的共同 IP，回退原始 DNS。
	NoCommon []string
	// NoAnswer 所有 DNS 都没有返回地址的域名（按字母序）。这些节点将按原逻辑失败。
	NoAnswer []string
	// Skipped 无需预检的节点数。
	Skipped int
	// Probes 实际发起的 TCP 探测数。
	Probes int
	// TimedOut 整体预算耗尽或被取消，剩余域名未处理。
	TimedOut bool
	// Truncated 表示至少一个域名的 DNS 答案超过采样上限；此时不能把
	// 未探测的地址推断为不可达或没有共同可达地址。
	Truncated bool

	// untrustedHints 在配置包含 DoH/DoT 或无效 DNS 条目时置 true：
	// 预检不能用系统 DNS 覆盖正式拨号的解析选择，也不应抑制 tester 的备用探测。
	untrustedHints bool
}

// Hints 供 tester 复用的域名预检结论（均为小写去尾点域名）。
// 仅作为减少冗余备用探测的提示，不直接替代真实代理拨号判定死活。
type Hints struct {
	NoAnswer    map[string]bool
	Unreachable map[string]bool
}

// Hints 返回可传给 tester 的归一化预检提示集合。
func (r Result) Hints() Hints {
	if r.untrustedHints {
		return Hints{}
	}
	h := Hints{}
	if len(r.NoAnswer) > 0 {
		h.NoAnswer = make(map[string]bool, len(r.NoAnswer))
		for _, host := range r.NoAnswer {
			if k := normalizeHintHost(host); k != "" {
				h.NoAnswer[k] = true
			}
		}
	}
	if len(r.Unreachable) > 0 {
		h.Unreachable = make(map[string]bool, len(r.Unreachable))
		for _, host := range r.Unreachable {
			if k := normalizeHintHost(host); k != "" {
				h.Unreachable[k] = true
			}
		}
	}
	return h
}

func normalizeHintHost(host string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
}

// IsUDPType 判断协议名是否为基于 UDP/QUIC 的协议（不参与 TCP 预检）。
func IsUDPType(proto string) bool {
	return udpTypes[strings.ToLower(strings.TrimSpace(proto))]
}

// Summary 返回一行可打印的摘要；没有可预检的域名时返回空串。
func (r Result) Summary() string {
	if r.Hosts == 0 {
		return ""
	}
	var b strings.Builder
	fmt.Fprintf(&b, "服务器域名 %d 个 → 已锁定域名 %d 个", r.Hosts, r.Pinned)
	if n := r.Hosts - r.Pinned; n > 0 {
		fmt.Fprintf(&b, "，未锁定 %d 个", n)
	}
	if len(r.Unreachable) > 0 {
		fmt.Fprintf(&b, "（全部不可达：%s）", joinLimited(r.Unreachable, 5))
	}
	if len(r.NoCommon) > 0 {
		fmt.Fprintf(&b, "（无共同可达 IP：%s）", joinLimited(r.NoCommon, 5))
	}
	if len(r.NoAnswer) > 0 {
		fmt.Fprintf(&b, "（DNS 无结果：%s）", joinLimited(r.NoAnswer, 5))
	}
	if r.TimedOut {
		b.WriteString("，部分域名因超时未处理")
	}
	if r.Truncated {
		b.WriteString("，部分域名 DNS 答案被截断，未据此判不可达")
	}
	if r.untrustedHints {
		b.WriteString("，DNS 配置不可信，已跳过系统解析与 TCP 探测")
	}
	return b.String()
}

func joinLimited(items []string, max int) string {
	if len(items) <= max {
		return strings.Join(items, "、")
	}
	return strings.Join(append(slices.Clone(items[:max]), fmt.Sprintf("等 %d 个", len(items))), "、")
}

// Run 执行预检并把可达 IP 钉进 Mihomo 全局 hosts。
// 必须在 Mihomo 全局解析器初始化之后、任何节点拨号之前调用。
func Run(ctx context.Context, entries []parser.NodeEntry, opt Options) Result {
	if len(opt.DNSServers) == 0 {
		// 与 proxyclient.SetupMihomo 的默认上游 DNS 保持一致，避免仅按系统 DNS 钉住域名。
		opt.DNSServers = config.DefaultDNSServers()
	}
	lookup := systemLookup
	if !opt.EnableIPv6 {
		lookup = systemLookupIPv4
	}
	return run(ctx, entries, opt, lookup, systemDial)
}

type lookupFunc func(ctx context.Context, host string) ([]netip.Addr, error)
type dialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

func systemLookup(ctx context.Context, host string) ([]netip.Addr, error) {
	return systemLookupNetwork(ctx, "ip", host)
}

func systemLookupIPv4(ctx context.Context, host string) ([]netip.Addr, error) {
	return systemLookupNetwork(ctx, "ip4", host)
}

func systemLookupNetwork(ctx context.Context, network, host string) ([]netip.Addr, error) {
	ips, err := net.DefaultResolver.LookupIP(ctx, network, host)
	if err != nil {
		return nil, err
	}
	return addrFromIPs(ips), nil
}

func systemDial(ctx context.Context, network, addr string) (net.Conn, error) {
	var d net.Dialer
	return d.DialContext(ctx, network, addr)
}

func addrFromIPs(ips []net.IP) []netip.Addr {
	out := make([]netip.Addr, 0, len(ips))
	for _, ip := range ips {
		if a, ok := netip.AddrFromSlice(ip); ok {
			out = append(out, a.Unmap())
		}
	}
	return out
}

// udpTypes 基于 UDP / QUIC 的协议：TCP 探测对其没有意义。
var udpTypes = map[string]bool{
	"hysteria":  true,
	"hy":        true,
	"hysteria2": true,
	"hy2":       true,
	"tuic":      true,
	"wireguard": true,
	"wg":        true,
	"masque":    true,
	"mieru":     true,
}

type hostTarget struct {
	host  string // 首次出现时的原始写法（Mihomo hosts 匹配不区分大小写）
	ports []string
}

func run(ctx context.Context, entries []parser.NodeEntry, opt Options, lookup lookupFunc, dial dialFunc) Result {
	targets, skipped := collectTargets(entries)
	res := Result{
		Skipped:        skipped,
		untrustedHints: !hasOnlyPlainDNS(opt.DNSServers),
	}
	if len(targets) == 0 {
		return res
	}
	res.Hosts = len(targets)
	if res.untrustedHints {
		// 系统 DNS 可能与实际 DoH/DoT 拨号器选择不同；无效混合配置也
		// 不能把系统答案当作可信提示。直接跳过整个预检，而不是只禁 pin。
		return res
	}

	ctx, cancel := context.WithTimeout(ctx, overallBudget)
	defer cancel()

	probeSem := make(chan struct{}, maxProbeWorkers)
	jobs := make(chan *hostTarget, len(targets))
	for i := range targets {
		jobs <- &targets[i]
	}
	close(jobs)

	var mu sync.Mutex
	var wg sync.WaitGroup
	for range min(maxHostWorkers, len(targets)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for t := range jobs {
				if ctx.Err() != nil {
					return
				}
				ips, allErrored, sampleTruncated := sampleIPsDetailedWithTruncation(ctx, t.host, opt.DNSServers, opt.EnableIPv6, lookup)
				if sampleTruncated {
					mu.Lock()
					res.Truncated = true
					mu.Unlock()
				}
				if ctx.Err() != nil {
					continue
				}
				if len(ips) == 0 {
					// 全部查询因超时/网络失败而报错时，不能当作明确的「DNS 无结果」提示。
					if !allErrored {
						mu.Lock()
						res.NoAnswer = append(res.NoAnswer, t.host)
						mu.Unlock()
					}
					continue
				}
				alive, probes, anyReachable := probeHost(ctx, t.ports, ips, dial, probeSem)
				mu.Lock()
				res.Probes += probes
				mu.Unlock()
				if ctx.Err() != nil {
					continue
				}
				if len(alive) == 0 {
					if sampleTruncated {
						// 只探了排序后的前 16 个地址，不能把其余地址
						// 的可达性当成已知失败。
						continue
					}
					mu.Lock()
					if anyReachable {
						res.NoCommon = append(res.NoCommon, t.host)
					} else {
						res.Unreachable = append(res.Unreachable, t.host)
					}
					mu.Unlock()
					continue
				}
				// DoH/DoT-only configurations do not have a trusted plain-DNS
				// answer to pin. System lookup results must not replace the DNS
				// choice used by the actual dialer.
				if !res.untrustedHints {
					if err := pinHost(t.host, alive); err == nil {
						mu.Lock()
						res.Pinned++
						mu.Unlock()
					}
				}
			}
		}()
	}
	wg.Wait()

	if ctx.Err() != nil {
		res.TimedOut = true
	}
	sort.Strings(res.Unreachable)
	sort.Strings(res.NoCommon)
	sort.Strings(res.NoAnswer)
	return res
}

// hasOnlyPlainDNS reports whether every configured upstream is a plain IP
// DNS server. Mihomo rejects the whole list when any entry is invalid, and
// DoH/DoT-only lists do not provide a trusted plain-DNS answer to pin. In
// either case, system lookup results must not replace the dialer's choice.
func hasOnlyPlainDNS(dnsServers []string) bool {
	for _, s := range dnsServers {
		if _, ok := plainDNSAddr(s); !ok {
			return false
		}
	}
	return true
}

// isUDPConfig also recognizes UDP transport and port-range shapes which do
// not have a single numeric port. Such nodes must still protect their domain
// from TCP-only preflight pinning.
func isUDPConfig(e parser.NodeEntry) bool {
	if IsUDPType(e.Type) {
		return true
	}
	if e.RawConfig == nil {
		return false
	}
	switch strings.ToLower(strings.TrimSpace(scalarString(e.RawConfig["transport"]))) {
	case "udp", "quic", "kcp":
		return true
	}
	if _, ok := e.RawConfig["port-range"]; ok && (e.Type == "" || e.Type == "mieru") {
		return true
	}
	return false
}

// collectTargets 按服务器域名（不区分大小写）归并需要预检的目标及其端口。
// UDP 类协议、server 为 IP 字面量、含通配符、缺少端口或端口非数字的节点直接跳过。
func collectTargets(entries []parser.NodeEntry) ([]hostTarget, int) {
	// hosts 按域名全局生效；只要 UDP 节点（含无单一 port 或 WireGuard peers）使用某域名，
	// 就不能用 TCP 探测结果限制它的解析，即使另有 TCP 节点也使用这个域名。
	udpHosts := make(map[string]bool)
	for _, e := range entries {
		if e.ParseError == "" && e.RawConfig != nil && isUDPConfig(e) {
			collectUDPHosts(e.RawConfig, udpHosts)
		}
	}
	byKey := make(map[string]*hostTarget)
	portSets := make(map[string]map[string]bool)
	var order []string
	skipped := 0
	for _, e := range entries {
		if e.ParseError != "" || e.RawConfig == nil || isUDPConfig(e) {
			skipped++
			continue
		}
		host, port, ok := serverHostPort(e.RawConfig)
		if !ok {
			skipped++
			continue
		}
		key := strings.ToLower(host)
		if udpHosts[key] {
			skipped++
			continue
		}
		t, ok := byKey[key]
		if !ok {
			t = &hostTarget{host: host}
			byKey[key] = t
			portSets[key] = make(map[string]bool)
			order = append(order, key)
		}
		if !portSets[key][port] {
			portSets[key][port] = true
			t.ports = append(t.ports, port)
		}
	}
	targets := make([]hostTarget, 0, len(order))
	for _, key := range order {
		targets = append(targets, *byKey[key])
	}
	return targets, skipped
}

func collectUDPHosts(raw map[string]any, dst map[string]bool) {
	if h := normalizeDomainOnly(scalarString(raw["server"])); h != "" {
		dst[h] = true
	}
	switch peers := raw["peers"].(type) {
	case []any:
		for _, item := range peers {
			if m, ok := item.(map[string]any); ok {
				if h := normalizeDomainOnly(scalarString(m["server"])); h != "" {
					dst[h] = true
				}
			}
		}
	case []map[string]any:
		for _, m := range peers {
			if h := normalizeDomainOnly(scalarString(m["server"])); h != "" {
				dst[h] = true
			}
		}
	}
}

func normalizeDomainOnly(host string) string {
	host = strings.TrimSpace(host)
	if host == "" {
		return ""
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.TrimSuffix(strings.TrimSpace(strings.Trim(host, "[]")), ".")
	if host == "" || strings.ContainsAny(host, "*+") {
		return ""
	}
	lower := strings.ToLower(host)
	if lower == "localhost" || strings.HasSuffix(lower, ".localhost") {
		return ""
	}
	if _, err := netip.ParseAddr(host); err == nil || net.ParseIP(host) != nil {
		return ""
	}
	return lower
}

// serverHostPort 从标准化节点配置里取出服务器域名与端口。
func serverHostPort(raw map[string]any) (host, port string, ok bool) {
	host = scalarString(raw["server"])
	port = scalarString(raw["port"])
	if host == "" {
		return "", "", false
	}
	// 兼容把端口直接写进 server 字段的写法
	if h, p, err := net.SplitHostPort(host); err == nil {
		if port == "" {
			port = p
		}
		host = h
	}
	host = strings.TrimSuffix(strings.TrimSpace(host), ".")
	if host == "" || strings.ContainsAny(host, "*+") {
		return "", "", false
	}
	lowerHost := strings.ToLower(host)
	if lowerHost == "localhost" || strings.HasSuffix(lowerHost, ".localhost") {
		return "", "", false // 本机回环域名无需公网可达性预检
	}
	if _, err := netip.ParseAddr(host); err == nil || net.ParseIP(host) != nil {
		return "", "", false // IP 直连，无需预检
	}
	p, err := strconv.Atoi(port)
	if err != nil || p < 1 || p > 65535 {
		return "", "", false
	}
	return host, strconv.Itoa(p), true
}

// scalarString 把 YAML / JSON 解析出的标量统一成字符串。
func scalarString(v any) string {
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case int:
		return strconv.Itoa(x)
	case int64:
		return strconv.FormatInt(x, 10)
	case json.Number:
		return x.String()
	default:
		return ""
	}
}

const dnsGraceWindow = 250 * time.Millisecond // 首个 DNS 返回结果后等待其余快 DNS 汇合的短窗口

// sampleIPs 并行向系统解析器与配置的上游 DNS 采样 host 的全部地址（去重、IPv4 优先）。
// 首个上游返回有效 IP 后只再等待 dnsGraceWindow 以便汇合快解析器，避免被单区超时 DNS 拖满 3s。
// sampleIPs 仅测试使用（丢弃 allErrored）；生产路径走 sampleIPsDetailed。
func sampleIPs(ctx context.Context, host string, dnsServers []string, enableIPv6 bool, lookup lookupFunc) []netip.Addr {
	ips, _ := sampleIPsDetailed(ctx, host, dnsServers, enableIPv6, lookup)
	return ips
}

func isNoSuchHostErr(err error) bool {
	if err == nil {
		return false
	}
	var dnsErr *net.DNSError
	if errors.As(err, &dnsErr) {
		return dnsErr.IsNotFound
	}
	return strings.Contains(strings.ToLower(err.Error()), "no such host")
}

// sampleIPsDetailed 保留原有测试/调用接口；生产路径使用带截断标记的版本。
func sampleIPsDetailed(ctx context.Context, host string, dnsServers []string, enableIPv6 bool, lookup lookupFunc) ([]netip.Addr, bool) {
	ips, allErrored, _ := sampleIPsDetailedWithTruncation(ctx, host, dnsServers, enableIPv6, lookup)
	return ips, allErrored
}

// sampleIPsDetailedWithTruncation 返回去重后的采样 IP、allErrored，以及
// 是否因为 maxIPsPerHost 截断了排序后的答案。
func sampleIPsDetailedWithTruncation(ctx context.Context, host string, dnsServers []string, enableIPv6 bool, lookup lookupFunc) ([]netip.Addr, bool, bool) {
	sampleCtx, cancelSample := context.WithCancel(ctx)
	defer cancelSample()

	var mu sync.Mutex
	seen := make(map[netip.Addr]bool)
	var out []netip.Addr
	var graceTimer *time.Timer
	graceStarted := false
	answeredOK := false
	notFound := false
	recordErr := func(err error) {
		mu.Lock()
		defer mu.Unlock()
		if err == nil {
			answeredOK = true
		} else if isNoSuchHostErr(err) {
			notFound = true
		}
	}
	add := func(ips []netip.Addr) {
		mu.Lock()
		defer mu.Unlock()
		before := len(out)
		for _, ip := range ips {
			ip = ip.Unmap()
			if !ip.IsValid() || (!enableIPv6 && ip.Is6()) || seen[ip] {
				continue
			}
			seen[ip] = true
			out = append(out, ip)
		}
		if before == 0 && len(out) > 0 && !graceStarted {
			graceStarted = true
			graceTimer = time.AfterFunc(dnsGraceWindow, cancelSample)
		}
	}

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		lctx, cancel := context.WithTimeout(sampleCtx, resolveTimeout)
		defer cancel()
		ips, err := lookup(lctx, host)
		recordErr(err)
		if err == nil {
			add(ips)
		}
	}()
	lookupNet := "ip"
	if !enableIPv6 {
		// 关闭 IPv6 时直接只查 A 记录，避免浪费 AAAA 解析耗时与流量。
		lookupNet = "ip4"
	}
	for _, server := range dnsServers {
		addr, ok := plainDNSAddr(server)
		if !ok {
			continue
		}
		wg.Add(1)
		go func(addr string) {
			defer wg.Done()
			lctx, cancel := context.WithTimeout(sampleCtx, resolveTimeout)
			defer cancel()
			r := &net.Resolver{
				PreferGo: true,
				Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
					return (&net.Dialer{}).DialContext(ctx, network, addr)
				},
			}
			ips, err := r.LookupIP(lctx, lookupNet, host)
			recordErr(err)
			if err == nil {
				add(addrFromIPs(ips))
			}
		}(addr)
	}
	wg.Wait()
	mu.Lock()
	if graceTimer != nil {
		graceTimer.Stop()
	}
	allErrored := len(out) == 0 && !answeredOK && !notFound
	mu.Unlock()

	sort.Slice(out, func(i, j int) bool {
		if out[i].Is4() != out[j].Is4() {
			return out[i].Is4()
		}
		return out[i].Less(out[j])
	})
	truncated := len(out) > maxIPsPerHost
	if truncated {
		out = out[:maxIPsPerHost]
	}
	return out, allErrored, truncated
}

// plainDNSAddr 把 dns_servers 条目规范化为 host:53；只接受 IP 字面量（含可选端口）。
func plainDNSAddr(server string) (string, bool) {
	server = strings.TrimSpace(server)
	if server == "" {
		return "", false
	}
	if _, _, err := net.SplitHostPort(server); err != nil {
		server = net.JoinHostPort(server, "53")
	}
	if _, err := netip.ParseAddrPort(server); err != nil {
		return "", false
	}
	return server, true
}

// probeHost 只返回所有目标端口都可达的 IP：hosts 是按域名而非端口生效的。
// 多端口域名按 IP 逐端口探测，任一端口不可达立即短路剩余端口，减少对死 IP 的无效拨号。
// 返回的可达 IP 按 TCP 建连累计 RTT 升序排列（相同耗时按地址排序），让 Mihomo 优先拨最快入口。
func probeHost(ctx context.Context, ports []string, ips []netip.Addr, dial dialFunc, sem chan struct{}) (alive []netip.Addr, probes int, anyReachable bool) {
	var mu sync.Mutex
	successes := make(map[netip.Addr]int)
	rttSum := make(map[netip.Addr]time.Duration)
	failedAt := make(map[netip.Addr]int)
	var probeCount int
	var wg sync.WaitGroup
	for _, ip := range ips {
		wg.Add(1)
		go func(ip netip.Addr) {
			defer wg.Done()
			for idx, port := range ports {
				select {
				case sem <- struct{}{}:
				case <-ctx.Done():
					return // 整体预算已耗尽：不再发起新探测
				}
				mu.Lock()
				probeCount++
				mu.Unlock()
				dctx, cancel := context.WithTimeout(ctx, probeTimeout)
				started := time.Now()
				conn, err := dial(dctx, "tcp", net.JoinHostPort(ip.String(), port))
				elapsed := time.Since(started)
				cancel()
				<-sem
				if err != nil {
					// 单 IP 只要有一个必选端口失败，就不可能满足“所有端口均可达”，立即短路其余端口。
					mu.Lock()
					failedAt[ip] = idx
					mu.Unlock()
					return
				}
				_ = conn.Close()
				mu.Lock()
				successes[ip]++
				rttSum[ip] += elapsed
				mu.Unlock()
			}
		}(ip)
	}
	wg.Wait()
	for ip, count := range successes {
		anyReachable = true
		if count == len(ports) {
			alive = append(alive, ip)
		}
	}
	// 多端口域名若前序端口短路后仍未发现任何可达端口，补测被跳过的端口以消除「全部不可达 / 无共同可达」对端口声明顺序的依赖。
	if len(alive) == 0 && !anyReachable && len(ports) > 1 && ctx.Err() == nil {
	fallbackLoop:
		for _, ip := range ips {
			failIdx, ok := failedAt[ip]
			if !ok {
				continue
			}
			for _, port := range ports[failIdx+1:] {
				select {
				case sem <- struct{}{}:
				case <-ctx.Done():
					break fallbackLoop
				}
				probeCount++
				dctx, cancel := context.WithTimeout(ctx, probeTimeout)
				conn, err := dial(dctx, "tcp", net.JoinHostPort(ip.String(), port))
				cancel()
				<-sem
				if err == nil {
					_ = conn.Close()
					anyReachable = true
					break fallbackLoop
				}
			}
		}
	}
	probes = probeCount
	sort.Slice(alive, func(i, j int) bool {
		if rttSum[alive[i]] != rttSum[alive[j]] {
			return rttSum[alive[i]] < rttSum[alive[j]]
		}
		return alive[i].Less(alive[j])
	})
	return alive, probes, anyReachable
}

// pinMu 仅保护本包中的并发写入。Mihomo 的 DomainTrie 并不支持并发读写，
// Run 必须仍在所有节点拨号之前完成。
var pinMu sync.Mutex

// pinHost 把可达 IP 写入 Mihomo 全局 hosts；之后本进程内对该域名的解析只返回这些 IP。
// 必须在任何节点拨号之前调用。
func pinHost(host string, ips []netip.Addr) error {
	hv, err := resolver.NewHostValueByIPs(ips)
	if err != nil {
		return err
	}
	pinMu.Lock()
	defer pinMu.Unlock()
	return resolver.DefaultHosts.Insert(host, hv)
}
