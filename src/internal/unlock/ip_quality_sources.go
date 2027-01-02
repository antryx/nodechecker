package unlock

import (
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/goccy/go-json"
)

// normalizeIPCacheKey merges IPv4 and IPv4-mapped IPv6 spellings while
// rejecting invalid input instead of letting it become an independent key.
func normalizeIPCacheKey(ip string) string {
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return ""
	}
	return addr.Unmap().String()
}

// whoisCacheKey 仅合并同一 IP：登记子分配可能小于 IPv4 /24 或 IPv6 /48。
func whoisCacheKey(ip string) string {
	return normalizeIPCacheKey(ip)
}

func isProdProxyClient(cli *http.Client) bool {
	if cli == nil || cli.Transport == nil {
		return false
	}
	tr, ok := cli.Transport.(*http.Transport)
	return ok && tr.TLSClientConfig == nil && tr.DialContext != nil
}

func queryRIPEStatWHOISWithFallback(ctx context.Context, cli *http.Client, ip string) (country, netname, descr string) {
	if !isProdProxyClient(cli) {
		return queryRIPEStatWHOIS(ctx, cli, ip)
	}
	pctx, cancel := context.WithTimeout(ctx, 3500*time.Millisecond)
	country, netname, descr = queryRIPEStatWHOIS(pctx, cli, ip)
	cancel()
	if country == "" && netname == "" && descr == "" && ctx.Err() == nil {
		return queryRIPEStatWHOIS(ctx, directWHOISClient, ip)
	}
	return country, netname, descr
}

// cachedQueryRIPEStatWHOIS 对同一 IP 做单飞查询并仅缓存成功结果。
// waitCtx 只决定当前调用者等多久；实际查询绑定 sharedCtx（整轮 RootCtx）+ 7s 上限，
// 避免首个调用者的单平台 10s 超时把相同出口的其他兄弟节点正在等待的共享查询一起取消。
// 失败结果立即逐出以便后续节点重试。
func cachedQueryRIPEStatWHOIS(waitCtx, sharedCtx context.Context, cli *http.Client, ip string) (country, netname, descr string) {
	if waitCtx == nil {
		waitCtx = context.Background()
	}
	key := whoisCacheKey(ip)
	if key == "" {
		return queryRIPEStatWHOIS(waitCtx, cli, ip)
	}
	var entry *cachedWHOIS
	loaded := false
	if existing, ok := ripeWHOISCache.Load(key); ok {
		entry, loaded = existing.(*cachedWHOIS), true
	} else if ripeWHOISCacheCount.Load() < maxIPCacheEntries {
		cand := &cachedWHOIS{done: make(chan struct{})}
		actual, wasLoaded := ripeWHOISCache.LoadOrStore(key, cand)
		entry, loaded = actual.(*cachedWHOIS), wasLoaded
		if !wasLoaded {
			ripeWHOISCacheCount.Add(1)
		}
	}
	if entry == nil {
		qctx, cancel := context.WithTimeout(waitCtx, 7*time.Second)
		defer cancel()
		return queryRIPEStatWHOISWithFallback(qctx, cli, ip)
	}
	if !loaded {
		if sharedCtx == nil {
			sharedCtx = context.Background()
		}
		sharedCtx = withIPProfileRetries(sharedCtx, waitCtx)
		goSafe(func() {
			defer func() {
				if !entry.ok && ripeWHOISCache.CompareAndDelete(key, entry) {
					ripeWHOISCacheCount.Add(-1)
				}
				close(entry.done)
			}()
			qctx, cancel := context.WithTimeout(sharedCtx, 7*time.Second)
			defer cancel()
			entry.country, entry.netname, entry.descr = queryRIPEStatWHOISWithFallback(qctx, cli, ip)
			entry.ok = entry.country != "" || entry.netname != "" || entry.descr != ""
		})
	}
	select {
	case <-entry.done:
		if waitCtx.Err() != nil {
			return "", "", ""
		}
		return entry.country, entry.netname, entry.descr
	case <-waitCtx.Done():
		return "", "", ""
	}
}

func normalizeTargetIP(ip string) string {
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return ""
	}
	return addr.Unmap().String()
}

// resolveIPAPIURL 在已知合法目标 IP 时把默认 ip-api.com 端点或显式 {ip} 模板改写为按目标 IP 查询，
// 防止多 IP SNAT 出口池或双栈节点因自查出口漂移而整条丢弃响应；自定义域名保持原样。
func resolveIPAPIURL(rawURL, initialIP string) string {
	normIP := normalizeTargetIP(initialIP)
	if strings.Contains(rawURL, "{ip}") {
		if normIP == "" {
			return ""
		}
		return strings.ReplaceAll(rawURL, "{ip}", normIP)
	}
	if normIP == "" {
		return rawURL
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	host := strings.ToLower(u.Hostname())
	if (host == "ip-api.com" || host == "pro.ip-api.com") && (u.Path == "/json" || u.Path == "/json/") {
		u.Path = "/json/" + normIP
		return u.String()
	}
	return rawURL
}

// resolveIPInfoURL 在已知合法目标 IP 时把默认 ipinfo.io/json 或显式 {ip} 模板改写为按目标 IP 查询；
// 模板带 {ip} 但缺少合法目标 IP 时返回空串以跳过本源；自定义域名保持原样。
func resolveIPInfoURL(rawURL, initialIP string) string {
	normIP := normalizeTargetIP(initialIP)
	if strings.Contains(rawURL, "{ip}") {
		if normIP == "" {
			return ""
		}
		return strings.ReplaceAll(rawURL, "{ip}", normIP)
	}
	if normIP == "" {
		return rawURL
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	host := strings.ToLower(u.Hostname())
	if host == "ipinfo.io" && u.Path == "/json" {
		u.Path = "/" + normIP + "/json"
		return u.String()
	}
	return rawURL
}

func queryRIPEStatPrefixOverview(ctx context.Context, cli *http.Client, ip string) (asn int, holder string) {
	code, body, _, err := doIPRequestRead(
		ctx,
		cli,
		http.MethodGet,
		"https://stat.ripe.net/data/prefix-overview/data.json?resource="+url.QueryEscape(ip),
		map[string]string{"Accept": "application/json"},
		nil,
		32*1024,
	)
	if err != nil || code != http.StatusOK {
		return 0, ""
	}
	var res struct {
		Data struct {
			ASNs []struct {
				ASN    int    `json:"asn"`
				Holder string `json:"holder"`
			} `json:"asns"`
		} `json:"data"`
	}
	if json.Unmarshal(body, &res) != nil || len(res.Data.ASNs) == 0 {
		return 0, ""
	}
	for _, a := range res.Data.ASNs {
		h := strings.TrimSpace(a.Holder)
		if a.ASN > 0 || h != "" {
			return a.ASN, h
		}
	}
	return 0, ""
}

func queryRIPEStatPrefixOverviewWithFallback(ctx context.Context, cli *http.Client, ip string) (asn int, holder string) {
	if !isProdProxyClient(cli) {
		return queryRIPEStatPrefixOverview(ctx, cli, ip)
	}
	pctx, cancel := context.WithTimeout(ctx, 2500*time.Millisecond)
	asn, holder = queryRIPEStatPrefixOverview(pctx, cli, ip)
	cancel()
	if asn <= 0 && holder == "" && ctx.Err() == nil {
		return queryRIPEStatPrefixOverview(ctx, directWHOISClient, ip)
	}
	return asn, holder
}

func cachedQueryRIPEStatPrefixOverview(waitCtx, sharedCtx context.Context, cli *http.Client, ip string) (asn int, holder string) {
	if waitCtx == nil {
		waitCtx = context.Background()
	}
	key := whoisCacheKey(ip)
	if key == "" {
		return queryRIPEStatPrefixOverview(waitCtx, cli, ip)
	}
	var entry *cachedRIPEPrefix
	loaded := false
	if existing, ok := ripePrefixCache.Load(key); ok {
		entry, loaded = existing.(*cachedRIPEPrefix), true
	} else if ripePrefixCacheCount.Load() < maxIPCacheEntries {
		cand := &cachedRIPEPrefix{done: make(chan struct{})}
		actual, wasLoaded := ripePrefixCache.LoadOrStore(key, cand)
		entry, loaded = actual.(*cachedRIPEPrefix), wasLoaded
		if !wasLoaded {
			ripePrefixCacheCount.Add(1)
		}
	}
	if entry == nil {
		qctx, cancel := context.WithTimeout(waitCtx, 5*time.Second)
		defer cancel()
		return queryRIPEStatPrefixOverviewWithFallback(qctx, cli, ip)
	}
	if !loaded {
		if sharedCtx == nil {
			sharedCtx = context.Background()
		}
		sharedCtx = withIPProfileRetries(sharedCtx, waitCtx)
		goSafe(func() {
			defer func() {
				if !entry.ok && ripePrefixCache.CompareAndDelete(key, entry) {
					ripePrefixCacheCount.Add(-1)
				}
				close(entry.done)
			}()
			qctx, cancel := context.WithTimeout(sharedCtx, 5*time.Second)
			defer cancel()
			entry.asn, entry.holder = queryRIPEStatPrefixOverviewWithFallback(qctx, cli, ip)
			entry.ok = entry.asn > 0 || entry.holder != ""
		})
	}
	select {
	case <-entry.done:
		if waitCtx.Err() != nil {
			return 0, ""
		}
		return entry.asn, entry.holder
	case <-waitCtx.Done():
		return 0, ""
	}
}

// queryScamalyticsScore 仅测试使用；生产路径走 queryScamalyticsScoreErr 以保留错误。
func queryScamalyticsScore(ctx context.Context, cli *http.Client, ip string) int {
	sc, _ := queryScamalyticsScoreErr(ctx, cli, ip)
	return sc
}

func queryScamalyticsScoreErr(ctx context.Context, cli *http.Client, ip string) (int, error) {
	ip = strings.TrimSpace(ip)
	if exitCooldownActive(&scamalyticsCooldowns, &scamalyticsCooldownsCount, ip) {
		return -1, nil
	}
	code, hdr, body, _, err := doIPRequestReadHeaders(
		ctx,
		cli,
		http.MethodGet,
		"https://scamalytics.com/ip/"+url.PathEscape(ip),
		nil,
		nil,
		64*1024,
	)
	if err != nil {
		return -1, err
	}
	if code == http.StatusTooManyRequests {
		noteExitCooldown(&scamalyticsCooldowns, &scamalyticsCooldownsCount, ip, parseRetryAfterSec(hdr), 120)
		return -1, nil
	}
	if incompleteIPSourceHTTPStatus(code) {
		return -1, fmt.Errorf("scamalytics HTTP %d", code)
	}
	if code != http.StatusOK {
		return -1, nil
	}
	if m := reScamalyticsSc.FindSubmatch(body); len(m) > 0 {
		s := string(m[1])
		if s == "" && len(m) > 2 {
			s = string(m[2])
		}
		if v, convErr := strconv.Atoi(s); convErr == nil && v >= 0 && v <= 100 {
			return v, nil
		}
	}
	return -1, fmt.Errorf("scamalytics response did not contain a valid score")
}

type stopForumSpamResult struct {
	ok        bool
	appears   bool
	frequency int
	torExit   bool
}

// queryStopForumSpam 仅测试使用（丢弃错误）；生产路径走 queryStopForumSpamErr 以保留错误。
// 查询 StopForumSpam 免费无 key 接口，不回退直连，避免泄漏被测 IP。
func queryStopForumSpam(ctx context.Context, cli *http.Client, ip string) stopForumSpamResult {
	res, _ := queryStopForumSpamErr(ctx, cli, ip)
	return res
}

func queryStopForumSpamErr(ctx context.Context, cli *http.Client, ip string) (stopForumSpamResult, error) {
	ip = strings.TrimSpace(ip)
	if ip == "" || checkIsBogon(ip) {
		return stopForumSpamResult{}, nil
	}
	if exitCooldownActive(&stopforumspamCooldowns, &stopforumspamCooldownsCount, ip) {
		return stopForumSpamResult{}, nil
	}
	u := "https://api.stopforumspam.org/api?ip=" + url.QueryEscape(ip) + "&json"
	code, hdr, body, _, err := doIPRequestReadHeaders(ctx, cli, http.MethodGet, u, map[string]string{
		"Accept": "application/json",
	}, nil, 16*1024)
	if err != nil {
		return stopForumSpamResult{}, err
	}
	if code == http.StatusTooManyRequests {
		noteExitCooldown(&stopforumspamCooldowns, &stopforumspamCooldownsCount, ip, parseRetryAfterSec(hdr), 120)
		return stopForumSpamResult{}, nil
	}
	if incompleteIPSourceHTTPStatus(code) {
		return stopForumSpamResult{}, fmt.Errorf("stopforumspam HTTP %d", code)
	}
	if code != http.StatusOK {
		return stopForumSpamResult{}, nil
	}
	var res struct {
		Success int `json:"success"`
		IP      struct {
			Value     string `json:"value"`
			Appears   *int   `json:"appears"`
			Frequency *int   `json:"frequency"`
			TorExit   *int   `json:"torexit"`
		} `json:"ip"`
	}
	if err := json.Unmarshal(body, &res); err != nil {
		return stopForumSpamResult{}, err
	}
	if res.Success != 1 {
		return stopForumSpamResult{}, nil
	}
	if res.IP.Appears == nil || res.IP.Frequency == nil {
		return stopForumSpamResult{}, fmt.Errorf("stopforumspam response missing appears/frequency")
	}
	if v := strings.TrimSpace(res.IP.Value); v != "" && !acceptProfileSourceIP(ip, v) {
		return stopForumSpamResult{}, nil
	}
	appears := *res.IP.Appears
	freq := *res.IP.Frequency
	if (appears != 0 && appears != 1) || freq < 0 {
		return stopForumSpamResult{}, fmt.Errorf("stopforumspam response contains invalid appears/frequency")
	}
	return stopForumSpamResult{
		ok:        true,
		appears:   appears == 1,
		frequency: freq,
		torExit:   res.IP.TorExit != nil && *res.IP.TorExit == 1,
	}, nil
}

// queryTorExitListCached 进程级单飞缓存 Tor Project 官方 bulk exit list（仅覆盖公网 IPv4）。
// IPv6 与拉取失败均返回 loaded=false，绝不把未覆盖报成「非 Tor」。
func queryTorExitListCached(waitCtx, sharedCtx context.Context, cli *http.Client, ip string) (loaded, hit bool) {
	if waitCtx == nil {
		waitCtx = context.Background()
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return false, false
	}
	addr = addr.Unmap()
	if !addr.Is4() || checkIsBogon(addr.String()) {
		return false, false
	}
	for attempt := 0; ; attempt++ {
		now := time.Now()
		torExitCache.mu.Lock()
		if now.Before(torExitCache.expiresAt) {
			if torExitCache.loaded {
				_, ok := torExitCache.addrs[addr]
				torExitCache.mu.Unlock()
				return true, ok
			}
			torExitCache.mu.Unlock()
			return false, false
		}
		// The final iteration still checks the published cache above. Only
		// then stop; otherwise a successful second attempt can be discarded.
		if attempt >= 2 {
			torExitCache.mu.Unlock()
			return false, false
		}
		if ch := torExitCache.inflight; ch != nil {
			torExitCache.mu.Unlock()
			select {
			case <-ch:
				continue
			case <-waitCtx.Done():
				return false, false
			}
		}
		ch := make(chan struct{})
		torExitCache.inflight = ch
		torExitCache.mu.Unlock()

		if sharedCtx == nil {
			sharedCtx = context.Background()
		}
		retries, _ := waitCtx.Value(ipProfileRetryKey{}).(int)
		sharedCtx = withIPProfileRetries(sharedCtx, waitCtx)
		goSafe(func() {
			var (
				parsed     map[netip.Addr]struct{}
				aborted    bool
				usedShared bool
			)
			completed := false
			defer func() {
				torExitCache.mu.Lock()
				if completed {
					if len(parsed) >= torExitListMinAddrs {
						torExitCache.loaded = true
						torExitCache.addrs = parsed
						torExitCache.expiresAt = time.Now().Add(torExitListTTL)
					} else if !aborted {
						torExitCache.loaded = false
						torExitCache.addrs = nil
						torExitCache.expiresAt = time.Now().Add(torExitListFailTTL)
					}
				}
				// A panic must release waiters too, but must not turn an
				// incomplete fetch into a global failure cooldown.
				if torExitCache.inflight == ch {
					torExitCache.inflight = nil
				}
				close(ch)
				torExitCache.mu.Unlock()
			}()
			if isProdProxyClient(cli) {
				// 公共列表不含任何被测节点 IP：优先直连拉取，避免被首节点生命周期拖累；
				// 若直连受限再回退到当前节点代理，且不让单节点取消污染全局失败冷却。
				parsed, _ = fetchTorExitListDetailed(context.WithValue(context.Background(), ipProfileRetryKey{}, retries), directTorListClient)
				if parsed == nil {
					usedShared = true
					parsed, aborted = fetchTorExitListDetailed(sharedCtx, cli)
				}
			} else {
				usedShared = true
				parsed, aborted = fetchTorExitListDetailed(sharedCtx, cli)
			}
			if usedShared && sharedCtx.Err() != nil {
				// Do not publish a response from a request whose owner budget
				// has already ended, even if a custom transport returns late.
				parsed, aborted = nil, true
			}
			completed = true
		})

		select {
		case <-ch:
			continue
		case <-waitCtx.Done():
			return false, false
		}
	}
}

func fetchTorExitListDetailed(parentCtx context.Context, cli *http.Client) (map[netip.Addr]struct{}, bool) {
	qctx, cancel := context.WithTimeout(parentCtx, 4*time.Second)
	defer cancel()
	code, _, body, _, truncated, err := retryIPRequest(qctx, func() (int, http.Header, []byte, string, bool, error) {
		return doRequestReadHeadersTruncated(qctx, cli, http.MethodGet, "https://check.torproject.org/torbulkexitlist", nil, nil, torExitListMaxBytes)
	})
	if err != nil {
		// Any request/body-read error leaves the observation incomplete,
		// including errors returned by a custom transport without a context
		// error. Never turn that shared-path failure into a global negative
		// cache entry; a later caller must be able to retry the fetch.
		return nil, true
	}
	if code != http.StatusOK {
		return nil, false
	}
	if truncated {
		// The list is only a positive lookup table. Never publish a prefix as
		// complete, and do not turn an incomplete response into a failure
		// cooldown either: the next caller should be able to retry it.
		return nil, true
	}
	out := make(map[netip.Addr]struct{}, 1024)
	for _, line := range strings.Split(string(body), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		addr, parseErr := netip.ParseAddr(line)
		if parseErr != nil {
			continue
		}
		addr = addr.Unmap()
		if !addr.Is4() || checkIsBogon(addr.String()) {
			continue
		}
		out[addr] = struct{}{}
	}
	if len(out) < torExitListMinAddrs {
		return nil, false
	}
	return out, false
}

func queryRIPEStatWHOIS(ctx context.Context, cli *http.Client, ip string) (country, netname, descr string) {
	u := "https://stat.ripe.net/data/whois/data.json?resource=" + url.QueryEscape(ip)
	code, body, _, err := doIPRequestRead(ctx, cli, http.MethodGet, u, map[string]string{
		"Accept": "application/json",
	}, nil, 512*1024)
	if err != nil || code != http.StatusOK {
		return "", "", ""
	}
	var res struct {
		Data struct {
			Records [][]struct {
				Key   string `json:"key"`
				Value string `json:"value"`
			} `json:"records"`
		} `json:"data"`
	}
	if json.Unmarshal(body, &res) != nil {
		return "", "", ""
	}
	type whoisRecord struct {
		country, netname, descr string
		hasCountry              bool
	}
	var latestRange, latestWithCountry whoisRecord
	for _, group := range res.Data.Records {
		isInetRange := false
		var rec whoisRecord
		for _, kv := range group {
			k := strings.ToLower(strings.TrimSpace(kv.Key))
			v := strings.TrimSpace(kv.Value)
			switch k {
			case "inetnum", "inet6num", "netrange":
				isInetRange = true
			case "country":
				up := strings.ToUpper(v)
				if len(up) == 2 && up != "EU" && up != "AP" && up != "ZZ" {
					if !rec.hasCountry {
						rec.country = up
						rec.hasCountry = true
					}
				}
			case "netname":
				if rec.netname == "" {
					rec.netname = v
				}
			case "descr", "orgname", "org-name", "owner":
				if rec.descr == "" {
					rec.descr = v
				}
			}
		}
		if isInetRange {
			// RIPEstat 按父块到子块排列：最后出现的 inetnum 最具体。
			// 每条记录独立解析，避免把父块 country 与子块 netname/descr 跨块拼接。
			latestRange = rec
			if rec.hasCountry {
				latestWithCountry = rec
			}
		}
	}
	chosen := latestRange
	if latestWithCountry.hasCountry {
		// 子块带明确国家码时整体采用；子块为 EU/AP 等泛区域码时仅国家码回退到带国家的父块，
		// 网段名与描述仍优先取最具体的子块（实际持有机构），子块缺失才回填父块。
		chosen.country = latestWithCountry.country
		if chosen.netname == "" {
			chosen.netname = latestWithCountry.netname
		}
		if chosen.descr == "" {
			chosen.descr = latestWithCountry.descr
		}
	}
	return chosen.country, chosen.netname, chosen.descr
}
