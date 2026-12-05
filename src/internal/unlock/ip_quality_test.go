package unlock

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func TestCleanIPModelClassification(t *testing.T) {
	cases := []struct {
		name     string
		prof     IPProfile
		wantCard string
	}{
		{
			name: "Clean Native Residential Broadband (HiNet TW)",
			prof: IPProfile{
				IP: "114.32.10.20", LandingCountry: "TW", WHOISCountry: "TW",
				ASN: 3462, ASOrg: "Chunghwa Telecom Co., Ltd.", ISPName: "Chunghwa Telecom Co., Ltd.", OrgName: "Chunghwa Telecom Co., Ltd.",
				ReverseDNS: "114-32-10-20.dynamic-ip.hinet.net",
				HasIPPure:  true, HasIPAPI: true, HasWHOIS: true, RawRes: true, FraudScore: 0,
			},
			wantCard: "原生 IP · 住宅 IP",
		},
		{
			name: "CleanIP 194.26.202.249 Exact Case (Cox ISP ASN + Third-party Chiron Reseller Subnet)",
			prof: IPProfile{
				IP: "194.26.202.249", LandingCountry: "US", WHOISCountry: "US",
				ASN: 22773, ASOrg: "Cox Communications Inc.", ISPName: "Cox Communications Inc.", OrgName: "Chiron Software LLC",
				HasIPPure: true, HasIPAPI: true, HasWHOIS: true, RawRes: true, FraudScore: 8,
			},
			wantCard: "原生 IP · 住宅 IP [代理商网段]",
		},
		{
			name: "Residential Proxy Pool (Home ISP marked as Proxy)",
			prof: IPProfile{
				IP: "73.15.1.9", LandingCountry: "US", WHOISCountry: "US",
				ASN: 7922, ASOrg: "Comcast Cable Communications", ISPName: "Comcast Cable", OrgName: "Comcast Cable",
				HasIPPure: true, HasIPAPI: true, HasWHOIS: true, RawRes: true, RawProxy: true, FraudScore: 45,
			},
			wantCard: "原生 IP · 住宅 IP [住宅代理]",
		},
		{
			name: "Static ISP Disagreement (Carrier ASN actually hosted in Datacenter)",
			prof: IPProfile{
				IP: "210.1.2.3", LandingCountry: "JP", WHOISCountry: "JP",
				ASN: 4713, ASOrg: "NTT Communications", ISPName: "NTT Communications", OrgName: "VPS Hosting Tokyo",
				HasIPPure: true, HasIPAPI: true, HasWHOIS: true, RawHosting: true, FraudScore: 15,
			},
			wantCard: "原生 IP · 机房 IP [ISP段托管]",
		},
		{
			name: "Native Clean Datacenter (Vultr JP)",
			prof: IPProfile{
				IP: "45.32.10.5", LandingCountry: "JP", WHOISCountry: "JP",
				ASN: 20473, ASOrg: "The Constant Company, LLC", ISPName: "Vultr Holdings", OrgName: "Vultr Holdings",
				HasIPPure: true, HasIPAPI: true, HasWHOIS: true, RawHosting: true, FraudScore: 5,
			},
			wantCard: "原生 IP · 机房 IP",
		},
		{
			name: "Broadcast Hosting VPS (US ARIN block announced in HK)",
			prof: IPProfile{
				IP: "154.12.1.1", LandingCountry: "HK", WHOISCountry: "US",
				ASN: 136907, ASOrg: "Huawei Cloud", OrgName: "Huawei Cloud",
				HasIPPure: true, HasIPAPI: true, HasWHOIS: true, RawHosting: true, RawProxy: true, FraudScore: 60,
			},
			wantCard: "广播 IP · 机房 IP [代理]",
		},
		{
			name: "Cloudflare WARP CDN Edge (Single-column CDN + Privacy Relay, not Broadcast)",
			prof: IPProfile{
				IP: "104.28.15.2", LandingCountry: "SG", WHOISCountry: "US",
				ASN: 13335, ASOrg: "Cloudflare, Inc.", OrgName: "Cloudflare WARP",
				HasIPPure: true, HasIPAPI: true, HasWHOIS: true, FraudScore: 0,
			},
			wantCard: "CDN [隐私中继]",
		},
		{
			name: "Public DNS Single-column Attribution",
			prof: IPProfile{
				IP: "8.8.8.8", LandingCountry: "JP", WHOISCountry: "US",
				ASN: 15169, ASOrg: "Google LLC", FraudScore: 0,
			},
			wantCard: "公共 DNS",
		},
		{
			name: "Missing Registration Info Preserves Unknown (Never False-Broadcast)",
			prof: IPProfile{
				IP: "203.0.113.50", LandingCountry: "DE",
				ASN: 24940, ASOrg: "Hetzner Online GmbH", RawHosting: true, FraudScore: 10,
			},
			wantCard: "未知 · 机房 IP",
		},
	}

	for _, tc := range cases {
		p := tc.prof
		EvaluateCleanIPModel(&p)
		// IP类型 列已移除，改为分别校验核心归属 / 接入用途 / IP标签
		card := cleanIPCard(&p)
		if card != tc.wantCard {
			t.Errorf("[%s] card: got %q, want %q", tc.name, card, tc.wantCard)
		}
		if tc.prof.IP == "104.28.15.2" && strings.Contains(card, "广播") {
			t.Errorf("CDN must never be judged as Broadcast per CleanIP rule, got %q", card)
		}
	}
}

// cleanIPCard 仅测试用：把三个独立列（核心归属 / 接入用途 / IP标签）拼回旧「IP类型」格式，
// 便于沿用原有的期望值断言，不改变生产代码。
func cleanIPCard(p *IPProfile) string {
	var core string
	if p.Attribution == AttrCDN || p.PrimaryType == TypeCDN {
		core = TypeCDN
	} else if p.Attribution == AttrPublicDNS || p.PrimaryType == TypePublicDNS {
		core = TypePublicDNS
	} else {
		attr := p.Attribution
		if attr == "" {
			attr = AttrUnknown
		}
		core = attr + " · " + p.PrimaryType
	}
	if len(p.Badges) > 0 {
		return core + " [" + strings.Join(p.Badges, "/") + "]"
	}
	return core
}

// TestASNLibraryCoverage 校验扩充后的 CDN / 运营商 ASN 库：
//   - 库内不得有重复键（Go map 字面量重复键会编译失败，此测主要防回退）
//   - 抽样断言各地区代表性 ASN 确实被识别为运营商
//   - 断言云主机 ASN 绝不能被算作 CDN（否则机房 IP 会被误标成 CDN）
func TestASNLibraryCoverage(t *testing.T) {
	// 各地区抽样：新增入库的运营商必须命中
	carriers := []struct {
		asn  int
		name string
	}{
		{4809, "中国电信 CN2"}, {9929, "中国联通 CUII"}, {58453, "中国移动国际 CMI"},
		{17924, "香港数码通 SmarTone"}, {38819, "香港移动 CSL"}, {9674, "台湾远传 FarEasTone"},
		{4780, "台湾 Seednet"}, {2497, "日本 IIJ"}, {2518, "日本 BIGLOBE"},
		{9644, "韩国 SK 电讯"}, {17547, "新加坡 M1"}, {9534, "马来西亚 Maxis"},
		{23693, "印尼 Telkomsel"}, {4761, "印尼 Indosat"}, {18403, "越南 FPT"},
		{4775, "菲律宾 Globe"}, {7843, "美国 Charter"}, {22394, "美国 Verizon Wireless"},
		{5769, "加拿大 Videotron"}, {5378, "英国 Vodafone UK"}, {1257, "瑞典 Tele2"},
		{3303, "瑞士 Swisscom"}, {6848, "比利时 Telenet"}, {6799, "希腊 OTE"},
		{12389, "俄罗斯 Rostelecom"}, {16135, "土耳其 Turkcell"}, {9500, "新西兰 One NZ"},
		{28573, "巴西 Claro"}, {22047, "智利 VTR"}, {33771, "肯尼亚 Safaricom"},
		{37611, "南非 Afrihost"}, {58807, "中国移动 CMI"},
	}
	for _, c := range carriers {
		if !knownCarrierISPASNs[c.asn] {
			t.Errorf("AS%d (%s) 未入库 knownCarrierISPASNs", c.asn, c.name)
		}
	}
	if len(knownCarrierISPASNs) < 150 {
		t.Errorf("运营商 ASN 库条目过少: %d，期望 >= 150", len(knownCarrierISPASNs))
	}

	// 云主机 / IDC 必须在 cdnASNs 之外，否则机房 IP 会被判成 CDN
	notCDN := []struct {
		asn  int
		name string
	}{
		{16509, "AWS"}, {14618, "AWS"}, {8075, "Microsoft Azure"},
		{14061, "DigitalOcean"}, {20473, "Vultr"}, {24940, "Hetzner"},
		{16276, "OVH"}, {136907, "Huawei Cloud"}, {37963, "Alibaba Cloud"},
		{45090, "Tencent Cloud"}, {51167, "Contabo"},
	}
	for _, c := range notCDN {
		if _, ok := cdnASNs[c.asn]; ok {
			t.Errorf("AS%d (%s) 是云主机/IDC，绝不能出现在 cdnASNs 中", c.asn, c.name)
		}
	}

	// 真 CDN 必须命中
	for _, asn := range []int{13335, 209242, 20940, 16625, 54113, 19551, 60068, 199524, 15133, 202623, 200325} {
		if _, ok := cdnASNs[asn]; !ok {
			t.Errorf("AS%d 应从 cdnASNs 中缺失", asn)
		}
	}
	if len(cdnASNs) < 12 {
		t.Errorf("CDN ASN 库条目过少: %d", len(cdnASNs))
	}
}

// TestNewCarrierASNClassifiedAsResidential 用新增的各国运营商 ASN 走完整评估流程，
// 确认能被判为「原生 · 住宅 IP」，而不是被误判成机房或 CDN。
func TestNewCarrierASNClassifiedAsResidential(t *testing.T) {
	cases := []struct {
		asn     int
		country string
		isp     string
	}{
		{1221, "AU", "Telstra Corporation"},
		{3303, "CH", "Swisscom (Schweiz) AG"},
		{28573, "BR", "Claro NXT Telecomunicacoes Ltda"},
		{9534, "MY", "Binariang Berhad"},
	}
	for _, c := range cases {
		p := IPProfile{
			IP: "1.2.3.4", LandingCountry: c.country, WHOISCountry: c.country,
			ASN: c.asn, ASOrg: c.isp, ISPName: c.isp, OrgName: c.isp,
			ReverseDNS: "static-1-2-3-4.example.net", // 无家宽关键词，靠 ASN 判定
			HasIPPure:  true, HasIPAPI: true, HasWHOIS: true,
			RawRes: true, FraudScore: 0,
		}
		EvaluateCleanIPModel(&p)
		card := cleanIPCard(&p)
		if !strings.Contains(card, "住宅 IP") {
			t.Errorf("AS%d (%s) 应判为住宅 IP，实际 %q", c.asn, c.isp, card)
		}
		if strings.Contains(card, "CDN") {
			t.Errorf("AS%d (%s) 不应判为 CDN，实际 %q", c.asn, c.isp, card)
		}
	}
}

// TestResidentialHostingKeywordBoundary 回归测试：
// 正规运营商的域名里天然含有 "host"（Afrihost）、"cloud" 等字样，
// 单标签关键词必须按域名标签边界匹配，否则会把家宽误判成机房。
func TestResidentialHostingKeywordBoundary(t *testing.T) {
	residential := []struct {
		name string
		rdns string
	}{
		{"Afrihost 南非", "static.afrihost.co.za"},
		{"Afrihost 裸域", "afrihost.co.za"},
	}
	for _, c := range residential {
		if containsAnyLabelToken(c.rdns, rdnsServerTokens) {
			t.Errorf("[%s] %q 不应命中机房关键词", c.name, c.rdns)
		}
	}
	// 真正的机房 rDNS 仍然必须命中
	servers := []string{
		"vps.example.com", "host.example.net", "srv-01.example.com",
		"cloud.example.org", "vds.example.io", "dedicated.example.com",
		"sub.host.example.net", // 标签边界后仍应命中
	}
	for _, r := range servers {
		if !containsAnyLabelToken(r, rdnsServerTokens) {
			t.Errorf("%q 应命中机房关键词", r)
		}
	}
	// 多段关键词（含点，如 your-server.de）保持原有的子串匹配
	if !containsAnyLabelToken("host1.your-server.de", rdnsServerTokens) {
		t.Error("your-server.de 应命中机房关键词")
	}
}

func TestFailedProfileIsNotCachedOrClassifiedAsHosting(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	env := &SharedEnv{LandingIP: "1.2.3.4", LandingCountry: "US", BaseTransport: &http.Transport{}}
	ipProfileCache.Delete("1.2.3.4|US")
	p := env.getOrFetchIPProfile(ctx)
	if p.Attribution != "-" || p.PrimaryType != "-" {
		t.Fatalf("failed query profile: %+v", p)
	}
	if _, ok := ipProfileCache.Load("1.2.3.4|US"); ok {
		t.Fatal("failed profile remained cached")
	}
}

func TestSourceIPMatch(t *testing.T) {
	for _, tc := range []struct {
		target, observed string
		want             bool
	}{
		{"2001:db8::1", "2001:0db8:0:0:0:0:0:1", true},
		{"2001:db8::1", "192.0.2.1", false},
		{"192.0.2.1", "", false}, {"", "192.0.2.1", true}, {"", "bad", false},
		{"::ffff:192.0.2.1", "192.0.2.1", true},
	} {
		if got := acceptProfileSourceIP(tc.target, tc.observed); got != tc.want {
			t.Errorf("%s %s: %v", tc.target, tc.observed, got)
		}
	}
}
func TestCloudflareAloneIsNotRelay(t *testing.T) {
	p := &IPProfile{IP: "104.28.0.1", ASN: 13335, ASOrg: "Cloudflare Inc", HasIPPure: true, FraudScore: -1}
	EvaluateCleanIPModel(p)
	if p.Attribution != AttrCDN || slices.Contains(p.Badges, "隐私中继") {
		t.Fatalf("%+v", p)
	}
}

func TestIPInfoOnlyProfileIsNotDiscardedAndSingleflightsWithoutLandingIP(t *testing.T) {
	var ipInfoHits atomic.Int32
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host == "ipinfo.test" {
			ipInfoHits.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"ip":"203.0.113.9","country":"JP","org":"AS20473 Vultr Holdings, LLC"}`)
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer tlsSrv.Close()

	addr := strings.TrimPrefix(tlsSrv.URL, "https://")
	tr := tlsSrv.Client().Transport.(*http.Transport).Clone()
	if tr.TLSClientConfig == nil {
		tr.TLSClientConfig = &tls.Config{}
	}
	tr.TLSClientConfig.InsecureSkipVerify = true
	tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	defer tr.CloseIdleConnections()

	env := &SharedEnv{
		BaseTransport: tr,
		IPApiURL:      "https://ipapi.test/json",
		IPHTTPSURL:    "https://ipinfo.test/json",
	}

	var wg sync.WaitGroup
	profiles := make([]*IPProfile, 3)
	for i := range profiles {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			profiles[idx] = env.getOrFetchIPProfile(context.Background())
		}(i)
	}
	wg.Wait()

	if got := ipInfoHits.Load(); got != 1 {
		t.Fatalf("expected singleflight ipinfo request count 1 when LandingIP is empty, got %d", got)
	}
	for i, p := range profiles {
		if p == nil || !p.HasIPInfo || p.Attribution == "-" || p.PrimaryType == "-" {
			t.Fatalf("profile %d with HasIPInfo should not be discarded: %+v", i, p)
		}
		if p.PrimaryType != TypeHosting {
			t.Errorf("profile %d PrimaryType = %q, want %q", i, p.PrimaryType, TypeHosting)
		}
	}
}

func TestPartialProfileNotPinnedInGlobalCacheAndRetriesAfterTotalFailure(t *testing.T) {
	var mode atomic.Int32
	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch mode.Load() {
		case 0:
			// 全部数据源失败：detectIPNative 必须返回 Err，且下一次重试应重新发起请求
			w.WriteHeader(http.StatusServiceUnavailable)
		case 1:
			// 仅有 ipinfo（缺少 WHOIS 与 ippure）：当前节点可用，但不应写入全局 ipProfileCache 污染后续节点
			if r.Host == "ipinfo.test" {
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"ip":"198.51.100.88","country":"US","org":"Example Hosting Corp"}`)
				return
			}
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	defer tlsSrv.Close()

	addr := strings.TrimPrefix(tlsSrv.URL, "https://")
	tr := tlsSrv.Client().Transport.(*http.Transport).Clone()
	if tr.TLSClientConfig == nil {
		tr.TLSClientConfig = &tls.Config{}
	}
	tr.TLSClientConfig.InsecureSkipVerify = true
	tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	defer tr.CloseIdleConnections()

	ipProfileCache.Delete("198.51.100.88|US")
	defer ipProfileCache.Delete("198.51.100.88|US")

	env := &SharedEnv{
		BaseTransport:  tr,
		LandingIP:      "198.51.100.88",
		LandingCountry: "US",
		IPApiURL:       "https://ipapi.test/json",
		IPHTTPSURL:     "https://ipinfo.test/json",
	}

	r1 := detectIPNative(context.Background(), env)
	if r1.RawValue != "-" || r1.Err == nil {
		t.Fatalf("total failure should return '-' with retryable Err, got %+v", r1)
	}

	mode.Store(1)
	p2 := env.getOrFetchIPProfile(context.Background())
	if p2 == nil || !p2.HasIPInfo || p2.OrgName != "Example Hosting Corp" {
		t.Fatalf("expected retry to parse non-AS org from ipinfo, got %+v", p2)
	}
	if _, cached := ipProfileCache.Load("198.51.100.88|US"); cached {
		t.Fatal("partial profile without WHOIS/IPPure must not remain in ipProfileCache")
	}
}

func TestCanUseUTLSSelection(t *testing.T) {
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) { return nil, net.ErrClosed }
	prodEnv := &SharedEnv{BaseTransport: &http.Transport{DialContext: dial}}
	if !prodEnv.canUseUTLS() {
		t.Fatal("expected proxy transport without custom TLSClientConfig to enable uTLS")
	}
	testEnv := &SharedEnv{BaseTransport: &http.Transport{DialContext: dial, TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	if testEnv.canUseUTLS() {
		t.Fatal("expected transport with custom TLSClientConfig to bypass uTLS")
	}
}
