package unlock

import (
	"context"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/antryx/nodechecker/internal/config"
	"github.com/goccy/go-json"
)

func (e *SharedEnv) buildIPProfile(parentCtx context.Context) *IPProfile {
	return e.buildIPProfileWithRetries(parentCtx, 0)
}

func (e *SharedEnv) buildIPProfileWithRetries(parentCtx context.Context, retries int) *IPProfile {
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	parentCtx = context.WithValue(parentCtx, ipProfileRetryKey{}, normalizeUnlockRetries(retries))
	p := &IPProfile{
		IP:             strings.TrimSpace(e.LandingIP),
		LandingCountry: strings.ToUpper(strings.TrimSpace(e.LandingCountry)),
		FraudScore:     -1,
	}

	ctx, cancel := context.WithTimeout(parentCtx, ipProfileBudget)
	defer cancel()
	cli := e.NewClient(3)

	var wg sync.WaitGroup
	var mu sync.Mutex
	var aborted atomic.Bool
	var incomplete atomic.Bool
	markIfAbort := func(err error) {
		if isTransportAbortErr(ctx, err) {
			aborted.Store(true)
		}
		// 即使错误不属于 transportAbort 的狭义子集，也不能把本轮画像
		// 当作所有适用来源都已完成后再跨节点复用。
		incomplete.Store(true)
	}
	markIncomplete := func() {
		incomplete.Store(true)
	}
	markTorIncomplete := func(targetIP string) {
		addr, err := netip.ParseAddr(strings.TrimSpace(targetIP))
		if err == nil && addr.Unmap().Is4() && !checkIsBogon(addr.String()) {
			markIncomplete()
		}
	}

	initialIP := p.IP // 启动并发请求前固定目标，避免并发读取 p.IP
	// Field precedence must not depend on which concurrent response arrives first.
	// Explicit landing country > ippure > ip-api > ipinfo, with empty values ignored.
	countryPriority, asnPriority, asOrgPriority := 0, 0, 0
	if p.LandingCountry != "" {
		countryPriority = 4
	}
	sourceConflict := false
	// 必须在 mu 保护下调用；无效地址不是来源冲突，已知落地 IP 时仍只丢弃不匹配的来源。
	acceptSource := func(reported string) bool {
		if acceptProfileSourceIP(p.IP, reported) {
			return true
		}
		if initialIP == "" && p.IP != "" && acceptProfileSourceIP("", reported) {
			sourceConflict = true
		}
		return false
	}

	// 数据源 1：my.ippure.com/v1/info（走节点出口自查：获取 isResidential、isBroadcast、fraudScore、ASN）
	wg.Add(1)
	goSafe(func() {
		defer wg.Done()
		code, body, _, err := doIPRequestRead(ctx, cli, http.MethodGet, "https://my.ippure.com/v1/info", map[string]string{
			"Accept": "application/json",
		}, nil, 16*1024)
		if err != nil {
			markIfAbort(err)
			return
		}
		if incompleteIPSourceHTTPStatus(code) {
			markIncomplete()
		}
		if code != http.StatusOK {
			return
		}
		var res struct {
			IP            string `json:"ip"`
			ASN           int    `json:"asn"`
			ASOrg         string `json:"asOrganization"`
			CountryCode   string `json:"countryCode"`
			FraudScore    *int   `json:"fraudScore"`
			IsResidential *bool  `json:"isResidential"`
			IsBroadcast   *bool  `json:"isBroadcast"`
		}
		if err := json.Unmarshal(body, &res); err != nil {
			markIncomplete()
			return
		}
		mu.Lock()
		defer mu.Unlock()
		if !acceptSource(res.IP) {
			return
		}
		p.HasIPPure = true
		if p.IP == "" && res.IP != "" {
			p.IP = res.IP
		}
		if country := strings.TrimSpace(res.CountryCode); country != "" && countryPriority < 3 {
			p.LandingCountry, countryPriority = strings.ToUpper(country), 3
		}
		if res.ASN > 0 && asnPriority < 3 {
			p.ASN, asnPriority = res.ASN, 3
		}
		if org := strings.TrimSpace(res.ASOrg); org != "" && asOrgPriority < 3 {
			p.ASOrg, asOrgPriority = org, 3
		}
		if res.FraudScore != nil && validIPPureFraudScore(*res.FraudScore) {
			p.FraudScore = *res.FraudScore
		}
		if res.IsResidential != nil {
			p.RawRes = *res.IsResidential
		}
		if res.IsBroadcast != nil {
			p.RawBroadcast = *res.IsBroadcast
			p.HasRawBcast = true
		}
	})

	// 数据源 2：ip-api.com（含 reverse 反向域名 PTR、isp、org、mobile、proxy、hosting）
	// 端点可通过 UnlockConfig.IPApiURL 覆盖（如付费 Pro HTTPS 端点），默认免费明文 HTTP。
	// 已知 initialIP 时对默认 ip-api.com / 显式 {ip} 模板直接带目标 IP 查询，避免多 IP SNAT 出口池或双栈漂移导致整条响应被丢弃。
	apiURL := strings.TrimSpace(e.IPApiURL)
	if apiURL == "" {
		apiURL = config.DefaultIPAPIURL
	}
	if !strings.EqualFold(apiURL, "off") {
		apiURL = resolveIPAPIURL(apiURL, initialIP)
	}
	wg.Add(1)
	goSafe(func() {
		defer wg.Done()
		if strings.EqualFold(apiURL, "off") || apiURL == "" {
			return
		}
		if initialIP != "" && ipapiCoolingDown(initialIP) {
			return
		}
		code, hdr, body, err := fetchIPAPI(ctx, cli, apiURL)
		if err != nil {
			markIfAbort(err)
			return
		}
		if incompleteIPSourceHTTPStatus(code) {
			markIncomplete()
		}
		var res struct {
			Status      string `json:"status"`
			Message     string `json:"message"`
			CountryCode string `json:"countryCode"`
			ISP         string `json:"isp"`
			Org         string `json:"org"`
			AS          string `json:"as"`
			Reverse     string `json:"reverse"`
			Mobile      *bool  `json:"mobile"`
			Proxy       *bool  `json:"proxy"`
			Hosting     *bool  `json:"hosting"`
			Query       string `json:"query"`
		}
		unmarshalErr := json.Unmarshal(body, &res)
		if unmarshalErr != nil {
			markIncomplete()
		}
		quotaKey := initialIP
		if quotaKey == "" && unmarshalErr == nil {
			quotaKey = strings.TrimSpace(res.Query)
		}
		rl, rlErr := strconv.Atoi(strings.TrimSpace(hdr.Get("X-Rl")))
		ttl, _ := strconv.Atoi(strings.TrimSpace(hdr.Get("X-Ttl")))
		quotaFail := code == http.StatusTooManyRequests || (rlErr == nil && rl <= 0) ||
			(unmarshalErr == nil && res.Status == "fail" && (strings.Contains(strings.ToLower(res.Message), "quota") || strings.Contains(strings.ToLower(res.Message), "limit")))
		if quotaFail {
			if quotaKey != "" {
				noteIPAPICooldown(quotaKey, ttl)
			}
		}
		if unmarshalErr != nil || code != http.StatusOK || res.Status != "success" {
			return
		}
		if strings.TrimSpace(res.Query) == "" {
			markIncomplete()
			return
		}
		mu.Lock()
		defer mu.Unlock()
		if !acceptSource(res.Query) {
			return
		}
		p.HasIPAPI = true
		if p.IP == "" && res.Query != "" {
			p.IP = res.Query
		}
		if country := strings.TrimSpace(res.CountryCode); country != "" && countryPriority < 2 {
			p.LandingCountry, countryPriority = strings.ToUpper(country), 2
		}
		if asnPriority < 2 && res.AS != "" {
			if m := reASNNum.FindStringSubmatch(res.AS); len(m) > 1 {
				if asn, err := strconv.Atoi(m[1]); err == nil && asn > 0 {
					p.ASN, asnPriority = asn, 2
				}
			}
		}
		if asOrgPriority < 2 && res.AS != "" {
			if idx := strings.IndexByte(res.AS, ' '); idx > 0 {
				if org := strings.TrimSpace(res.AS[idx+1:]); org != "" {
					p.ASOrg, asOrgPriority = org, 2
				}
			}
		}
		// ip-api 的非空字段优先于 ipinfo；空值不能抹掉先到的伴生源。
		if value := strings.TrimSpace(res.ISP); value != "" {
			p.ISPName = value
		}
		if value := strings.TrimSpace(res.Org); value != "" {
			p.OrgName = value
		}
		if value := strings.ToLower(strings.TrimSpace(res.Reverse)); value != "" {
			p.ReverseDNS = value
		}
		if res.Mobile != nil {
			p.RawMobile = *res.Mobile
		}
		if res.Hosting != nil {
			p.RawHosting = *res.Hosting
			p.HasRawHosting = true
		}
		if res.Proxy != nil {
			p.RawProxy = *res.Proxy
			p.HasIPAPIRisk = true
		}
	})

	// 数据源 2b：ipinfo.io（免费 HTTPS 伴生源，约 5 万次/月，无需 key）
	// 与 ip-api 并发双查，互相印证；响应缺 ip/country/org 视为本源无数据，不影响 ip-api 结果。
	{
		ipInfoURL := strings.TrimSpace(e.IPHTTPSURL)
		enabled := !strings.EqualFold(ipInfoURL, "off") // 显式 off 关闭本源
		if ipInfoURL == "" {
			ipInfoURL = config.DefaultIPHTTPSURL
		}
		if enabled {
			ipInfoURL = resolveIPInfoURL(ipInfoURL, initialIP)
			if ipInfoURL == "" {
				// 模板要求已知落地 IP，但本次检测尚未拿到 → 跳过本源（不阻断 ip-api/WHOIS）
				enabled = false
			}
		}
		if enabled && (initialIP == "" || !exitCooldownActive(&ipinfoCooldowns, &ipinfoCooldownsCount, initialIP)) {
			wg.Add(1)
			goSafe(func() {
				defer wg.Done()
				code, hdr, body, _, err := doIPRequestReadHeaders(ctx, cli, http.MethodGet, ipInfoURL, map[string]string{
					"Accept": "application/json",
				}, nil, 16*1024)
				if err != nil {
					markIfAbort(err)
					return
				}
				if incompleteIPSourceHTTPStatus(code) {
					markIncomplete()
				}
				if code == http.StatusTooManyRequests && initialIP != "" {
					noteExitCooldown(&ipinfoCooldowns, &ipinfoCooldownsCount, initialIP, parseRetryAfterSec(hdr), 120)
					return
				}
				if code != http.StatusOK {
					return
				}
				var res struct {
					IP       string `json:"ip"`
					Hostname string `json:"hostname"`
					City     string `json:"city"`
					Region   string `json:"region"`
					Country  string `json:"country"`
					Org      string `json:"org"` // 形如 "AS15169 Google LLC"
				}
				if err := json.Unmarshal(body, &res); err != nil {
					markIncomplete()
					return
				}
				// ipinfo.io 限速/错误时返回 429 状态码的 JSON（{"status":429,...}），该形状没有 ip 字段，这里自然丢弃
				if strings.TrimSpace(res.IP) == "" {
					return
				}
				mu.Lock()
				defer mu.Unlock()
				if !acceptSource(res.IP) {
					return
				}
				p.HasIPInfo = true
				if p.IP == "" && res.IP != "" {
					p.IP = strings.TrimSpace(res.IP)
				}
				if country := strings.TrimSpace(res.Country); country != "" && countryPriority < 1 {
					p.LandingCountry, countryPriority = strings.ToUpper(country), 1
				}
				if p.ReverseDNS == "" && res.Hostname != "" {
					p.ReverseDNS = strings.ToLower(strings.TrimSpace(res.Hostname))
				}
				if org := strings.TrimSpace(res.Org); org != "" {
					rest := org
					if idx := strings.IndexByte(org, ' '); idx > 0 && reASNNum.MatchString(org[:idx]) {
						if asnPriority < 1 {
							if m := reASNNum.FindStringSubmatch(org[:idx]); len(m) > 1 {
								if asn, err := strconv.Atoi(m[1]); err == nil && asn > 0 {
									p.ASN, asnPriority = asn, 1
								}
							}
						}
						rest = strings.TrimSpace(org[idx+1:])
					}
					if rest != "" {
						if asOrgPriority < 1 {
							p.ASOrg, asOrgPriority = rest, 1
						}
						if p.OrgName == "" {
							p.OrgName = rest
						}
						if p.ISPName == "" {
							p.ISPName = rest
						}
					}
				}
			})
		}
	}

	// 数据源 3：RIPEstat 全球 RIR 官方分配资料 WHOIS（若已知 LandingIP，直接并发拉取权威登记国与网段持有机构）
	if initialIP != "" {
		wg.Add(1)
		goSafe(func() {
			targetIP := initialIP
			defer wg.Done()
			wCountry, wNet, wDescr := cachedQueryRIPEStatWHOIS(ctx, e.RootCtx, cli, targetIP)
			if wCountry == "" && wNet == "" && wDescr == "" {
				markIncomplete()
				return
			}
			mu.Lock()
			defer mu.Unlock()
			p.HasWHOIS = true
			p.WHOISCountry = wCountry
			p.WHOISNetName = wNet
			p.WHOISDescr = wDescr
		})

		// 数据源 4：Scamalytics 欺诈分（独立存储，不冒充 ippure FraudScore；与前置源并发）
		wg.Add(1)
		goSafe(func() {
			targetIP := initialIP
			defer wg.Done()
			sc, err := queryScamalyticsScoreErr(ctx, cli, targetIP)
			if err != nil {
				markIfAbort(err)
				return
			}
			if sc < 0 {
				return
			}
			mu.Lock()
			p.HasScamalytics = true
			p.ScamalyticsScore = sc
			mu.Unlock()
		})

		// 数据源 5：StopForumSpam 免费无 key 滥用举报 API（独立证据，不依赖欺诈分）
		wg.Add(1)
		goSafe(func() {
			targetIP := initialIP
			defer wg.Done()
			sfs, err := queryStopForumSpamErr(ctx, cli, targetIP)
			if err != nil {
				markIfAbort(err)
				return
			}
			if !sfs.ok {
				return
			}
			mu.Lock()
			p.HasStopForumSpam = true
			p.SFSAppears = sfs.appears
			p.SFSFrequency = sfs.frequency
			p.SFSTorExit = sfs.torExit
			mu.Unlock()
		})

		// 数据源 6：Tor Project 官方 bulk exit list（仅覆盖 IPv4，进程级缓存，单飞拉取）
		wg.Add(1)
		goSafe(func() {
			targetIP := initialIP
			defer wg.Done()
			loaded, hit := queryTorExitListCached(ctx, e.RootCtx, cli, targetIP)
			if !loaded {
				markTorIncomplete(targetIP)
				return
			}
			mu.Lock()
			p.HasTorList = true
			p.InTorList = hit
			mu.Unlock()
		})
	}

	wg.Wait()

	if sourceConflict {
		// 不基于先返回的地址补查 WHOIS/风险分，也不输出任何一方的画像。
		return &IPProfile{SourceConflict: true, FraudScore: -1, Attribution: AttrUnknown, PrimaryType: TypeUnknown, transportAborted: aborted.Load(), incomplete: incomplete.Load()}
	}

	// 若刚通过数据源 1/2 才拿到 IP（此前 initialIP 为空），并发补查 WHOIS / Scamalytics / StopForumSpam / Tor list；
	// 若并发阶段已对同一 IP 查过，不在同一个 9s 窗口内立即重打限流/超时端点。
	var wg2 sync.WaitGroup
	if !p.HasWHOIS && p.IP != "" && !(initialIP != "" && acceptProfileSourceIP(initialIP, p.IP)) {
		targetIP := p.IP
		wg2.Add(1)
		goSafe(func() {
			defer wg2.Done()
			wCountry, wNet, wDescr := cachedQueryRIPEStatWHOIS(ctx, e.RootCtx, cli, targetIP)
			if wCountry == "" && wNet == "" && wDescr == "" {
				markIncomplete()
				return
			}
			mu.Lock()
			p.HasWHOIS = true
			p.WHOISCountry = wCountry
			p.WHOISNetName = wNet
			p.WHOISDescr = wDescr
			mu.Unlock()
		})
	}
	if initialIP == "" && p.IP != "" {
		targetIP := p.IP
		wg2.Add(3)
		goSafe(func() {
			defer wg2.Done()
			sc, err := queryScamalyticsScoreErr(ctx, cli, targetIP)
			if err != nil {
				markIfAbort(err)
				return
			}
			if sc < 0 {
				return
			}
			mu.Lock()
			p.HasScamalytics = true
			p.ScamalyticsScore = sc
			mu.Unlock()
		})
		goSafe(func() {
			defer wg2.Done()
			sfs, err := queryStopForumSpamErr(ctx, cli, targetIP)
			if err != nil {
				markIfAbort(err)
				return
			}
			if !sfs.ok {
				return
			}
			mu.Lock()
			p.HasStopForumSpam = true
			p.SFSAppears = sfs.appears
			p.SFSFrequency = sfs.frequency
			p.SFSTorExit = sfs.torExit
			mu.Unlock()
		})
		goSafe(func() {
			defer wg2.Done()
			loaded, hit := queryTorExitListCached(ctx, e.RootCtx, cli, targetIP)
			if !loaded {
				markTorIncomplete(targetIP)
				return
			}
			mu.Lock()
			p.HasTorList = true
			p.InTorList = hit
			mu.Unlock()
		})
	}
	// 当并发源均未给出 ASN（如双源短暂 429/网络波动或仅拿到纯分数）时，
	// 才条件性调用 RIPEstat prefix-overview 兜底补全 ASN 与 holder，正常节点零额外请求。
	if p.IP != "" && p.ASN == 0 {
		targetIP := p.IP
		wg2.Add(1)
		goSafe(func() {
			defer wg2.Done()
			asn, holder := cachedQueryRIPEStatPrefixOverview(ctx, e.RootCtx, cli, targetIP)
			if asn <= 0 && holder == "" {
				markIncomplete()
				return
			}
			mu.Lock()
			defer mu.Unlock()
			p.HasPrefixOverview = true
			if p.ASN == 0 && asn > 0 {
				p.ASN = asn
			}
			if p.ASOrg == "" && holder != "" {
				p.ASOrg = holder
			}
			if p.OrgName == "" && holder != "" {
				p.OrgName = holder
			}
		})
	}
	wg2.Wait()
	p.transportAborted = aborted.Load()
	p.incomplete = incomplete.Load()

	if !p.HasIPPure && !p.HasIPAPI && !p.HasIPInfo && !p.HasWHOIS && !p.HasPrefixOverview && !validIPPureFraudScore(p.FraudScore) && !p.HasScamalytics && !p.HasStopForumSpam && !p.InTorList && !isPublicDNSIP(p.IP) {
		// 没有证据时不推断机房，也不把无法检查的标签报告为“无”。
		p.Attribution = "-"
		p.PrimaryType = "-"
		return p
	}
	EvaluateCleanIPModel(p)
	return p
}
