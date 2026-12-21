package unlock

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/antryx/nodechecker/internal/config"
	"github.com/goccy/go-json"
)

// ============================================================================
// CleanIP 标准多维出口 IP 分类引擎
// 参考规范：
//   1. https://cleanip.io/ip-types (核心归属 / 六大主要IP类型 / 附属徽章)
//   2. https://cleanip.io/knowledge/native-ip-vs-broadcast-ip (RIR登记国 vs 定位国；CDN与公共DNS单列；缺失保未知)
//   3. https://cleanip.io/residential-ip-check (三层证据判定真住宅/移动网络 vs 静态ISP机房托管分歧 vs 住宅代理/代理商网段)
//
// 注：CleanIP 的「纯净度 0-100」（A+~F）与「风险分 0-100」两套打分体系未实现，
// 故意不输出 —— 两者都是黑盒加权，无法用探测数据复现，给不出可自证的数值。
// 只输出有观测证据支撑的正交单值列：核心归属、接入用途、网段特征、匿名属性、滥用信号、核验覆盖。
// ============================================================================

// CoreAttribution 核心归属（五态互斥；CDN/公共DNS 统一记「不适用」，避免与接入用途双写）
const (
	AttrNative    = "原生"
	AttrBroadcast = "广播"
	AttrNA        = "不适用"
	AttrBogon     = "Bogon"
	AttrUnknown   = "未知"
)

// PrimaryIPType 主要 IP 类型（对齐 CleanIP/IPFinal 细粒度交集；证据不足保留未知，不默认推断机房）
const (
	TypeResidential = "住宅"
	TypeMobile      = "移动"
	TypeHosting     = "机房"
	TypeBusiness    = "企业"
	TypeEducation   = "教育"
	TypeGovernment  = "政府"
	TypeCDN         = "CDN"
	TypePublicDNS   = "公共DNS"
	TypeUnknown     = "未知"
)

// IPProfile 汇总多源探测与三层证据推理后的完整出口 IP 档案
type IPProfile struct {
	IP             string
	SourceConflict bool // 未知落地 IP 时，自查来源返回了不同的有效 IP
	LandingCountry string
	WHOISCountry   string
	WHOISNetName   string
	WHOISDescr     string
	ASN            int
	ASOrg          string
	ISPName        string
	OrgName        string
	ReverseDNS     string

	// 原始探测源成功标记与信号
	HasIPPure         bool
	HasIPAPI          bool
	HasIPAPIRisk      bool // ip-api 显式返回了 proxy 字段（未缺失）
	HasIPInfo         bool // ipinfo.io（免费 HTTPS 伴生源）
	HasWHOIS          bool
	HasPrefixOverview bool // RIPEstat prefix-overview 兜底拿到 ASN/holder（仅在 ASN==0 时触发）
	HasScamalytics    bool // scamalytics.com 显式返回了 0~100 欺诈分（独立于 FraudScore）
	HasStopForumSpam  bool // api.stopforumspam.org 显式返回了 appears/frequency
	HasTorList        bool // check.torproject.org/torbulkexitlist 成功加载且目标为 IPv4
	RawRes            bool // ippure isResidential
	RawMobile         bool // ip-api mobile
	RawHosting        bool // ip-api hosting
	HasRawHosting     bool // ip-api 是否显式返回 hosting；false 与缺失不能混用
	RawProxy          bool // ip-api proxy
	RawBroadcast      bool // ippure isBroadcast
	HasRawBcast       bool
	FraudScore        int  // 仅来自 ippure 的 fraudScore（0~100，-1 表示未获取到）
	ScamalyticsScore  int  // 仅来自 scamalytics 的 fraud score（0~100，配合 HasScamalytics 使用）
	SFSAppears        bool // StopForumSpam appears == 1
	SFSFrequency      int  // StopForumSpam frequency
	SFSTorExit        bool // StopForumSpam torexit == 1
	InTorList         bool // 目标 IPv4 命中 Tor Project 官方 bulk exit list

	// 正交拆分输出字段（Excel 单列单义，零 "/" 拼接）
	Attribution   string // 原生 | 广播 | 不适用 | Bogon | 未知
	PrimaryType   string // 住宅 | 移动 | 机房 | 企业 | 教育 | 政府 | CDN | 公共DNS | 未知
	SubnetFeature string // 正常 | ISP段托管 | 代理商网段 | 非ISP子段 | 未知
	AnonLabel     string // 无 | Tor | 隐私中继 | 住宅代理 | 疑似代理 | 未核全
	AbuseLabel    string // 无 | 高危滥用 | 滥用举报 | 单源高分 | 未核全
	CoverageValid int    // 有效返回的风险源个数
	CoverageTotal int    // 按协议族动态计算的分母（IPv4 为 5，IPv6 为 3）

	transportAborted bool // 发起节点的代理传输被提前关闭/取消，禁止将残缺画像固化到进程缓存
	incomplete       bool // 本轮有适用数据源未完成；只允许同一节点复用，禁止跨节点缓存
}

type cachedIPProfile struct {
	done    chan struct{}
	profile *IPProfile
}

const maxIPCacheEntries = 4096

var (
	ipProfileCache      sync.Map // key: "ip|country" -> *cachedIPProfile
	ipProfileCacheCount atomic.Int64
)

// ipProfileBudget 是单次出口 IP 画像（RIR 反查 + 风险库）的总预算。
// 外层 singleflight 与 buildIPProfile 各自设一次是有意的双重保险：
// 任一处被绕过（例如将来新增调用方）都不会让画像阶段无上限等待。
const ipProfileBudget = 9 * time.Second

// directOriginTransport 只允许固定官方 HTTPS origin。重定向会被客户端关闭，
// 同时 RoundTrip 还会二次校验 scheme/host/port，避免将来新增调用点绕过约束。
type directOriginTransport struct {
	allowedHost string
	base        *http.Transport
}

func (t *directOriginTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil || req.URL == nil || !directOriginURL(req.URL, t.allowedHost) {
		return nil, fmt.Errorf("direct request must use https://%s (443)", t.allowedHost)
	}
	return t.base.RoundTrip(req)
}

func directOriginURL(u *url.URL, allowedHost string) bool {
	if u == nil || !strings.EqualFold(u.Scheme, "https") || !strings.EqualFold(u.Hostname(), allowedHost) {
		return false
	}
	port := u.Port()
	return port == "" || port == "443"
}

func newDirectOriginClient(timeout time.Duration, allowedHost string) *http.Client {
	return &http.Client{
		Timeout: timeout,
		Transport: &directOriginTransport{
			allowedHost: allowedHost,
			base:        &http.Transport{Proxy: nil},
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
}

// RIPEstat fallback is explicitly direct: ignore environment proxy settings.
var directWHOISClient = newDirectOriginClient(6*time.Second, "stat.ripe.net")

// 公共 Tor 出口列表不含任何被测节点 IP，生产环境优先直连拉取（忽略系统代理），
// 避免首节点提前 Close() 或慢节点把失败缓存 2 分钟而连带废掉整轮检测。
var directTorListClient = newDirectOriginClient(4*time.Second, "check.torproject.org")

// cachedWHOIS 合并同一 IP 的 RIPEstat WHOIS 查询。
// 更宽的固定网段可能含有不同子分配，不能无验证地共享登记信息。
type cachedWHOIS struct {
	done                    chan struct{}
	country, netname, descr string
	ok                      bool
}

var (
	ripeWHOISCache       sync.Map // key: "202.50.253.41" -> *cachedWHOIS
	ripeWHOISCacheCount  atomic.Int64
	ripePrefixCache      sync.Map // key: "202.50.253.41" -> *cachedRIPEPrefix
	ripePrefixCacheCount atomic.Int64
)

type cachedRIPEPrefix struct {
	done   chan struct{}
	asn    int
	holder string
	ok     bool
}

// ipapiCooldowns 记录「单个出口 IP」在 ip-api 上的限流冷却截止时间。
// 所有情报请求都经被测节点代理发出，45 次/分钟免费额度按出口 IP 计（免费共享节点常被其他用户打满），
// 因此冷却必须按出口 IP 隔离，绝不能全局停用而影响其他出口正常的节点。
var (
	ipapiCooldowns              sync.Map // key: exit IP -> time.Time (cooldown until)
	ipapiCooldownsCount         atomic.Int64
	ipinfoCooldowns             sync.Map // key: exit IP -> time.Time
	ipinfoCooldownsCount        atomic.Int64
	scamalyticsCooldowns        sync.Map // key: exit IP -> time.Time
	scamalyticsCooldownsCount   atomic.Int64
	stopforumspamCooldowns      sync.Map // key: exit IP -> time.Time
	stopforumspamCooldownsCount atomic.Int64
)

func init() {
	Register(PlatformDef{
		ID:         "ip_native",
		ColumnName: "核心归属",
		Category:   "Risk",
		Detect:     detectIPNative,
	})
	Register(PlatformDef{
		ID:         "ip_usage",
		ColumnName: "接入用途",
		Category:   "Risk",
		Detect:     detectIPUsage,
	})
	Register(PlatformDef{
		ID:         "ip_subnet",
		ColumnName: "网段特征",
		Category:   "Risk",
		Detect:     detectIPSubnet,
	})
	Register(PlatformDef{
		ID:         "ip_anon",
		ColumnName: "匿名属性",
		Category:   "Risk",
		Detect:     detectIPAnon,
	})
	Register(PlatformDef{
		ID:         "ip_abuse",
		ColumnName: "滥用信号",
		Category:   "Risk",
		Detect:     detectIPAbuse,
	})
	Register(PlatformDef{
		ID:         "ip_coverage",
		ColumnName: "核验覆盖",
		Category:   "Risk",
		Detect:     detectIPCoverage,
	})
	Register(PlatformDef{
		ID:            "ip_pure_score",
		ColumnName:    "IPPure分",
		Category:      "Risk",
		OptionalBlank: true,
		Detect:        detectIPPureScore,
	})
	Register(PlatformDef{
		ID:            "ip_scam_score",
		ColumnName:    "Scam分",
		Category:      "Risk",
		OptionalBlank: true,
		Detect:        detectIPScamScore,
	})
	Register(PlatformDef{
		ID:            "ip_asn",
		ColumnName:    "ASN/机构",
		Category:      "Risk",
		OptionalBlank: true,
		Detect:        detectIPASN,
	})
}

// 公共递归 DNS 解析器 IP 集合（CleanIP 规范：单列为「公共 DNS」，不比较登记国、不判原生或广播）
// 所有 IPv6 条目均以 netip.Addr 规范化后的压缩小写形式存储，查询经 isPublicDNSIP 归一化。
var publicDNSIPs = map[string]bool{
	"1.1.1.1": true, "1.0.0.1": true,
	"8.8.8.8": true, "8.8.4.4": true,
	"9.9.9.9": true, "149.112.112.112": true,
	"208.67.222.222": true, "208.67.220.220": true,
	"223.5.5.5": true, "223.6.6.6": true,
	"119.29.29.29": true, "114.114.114.114": true,
	"94.140.14.14": true, "94.140.15.15": true,
	"76.76.2.0": true, "76.76.10.0": true,
	// IPv6 官方公共递归 DNS
	"2606:4700:4700::1111": true, "2606:4700:4700::1001": true, // Cloudflare
	"2001:4860:4860::8888": true, "2001:4860:4860::8844": true, // Google
	"2620:fe::fe": true, "2620:fe::9": true, // Quad9
	"2620:119:35::35": true, "2620:119:53::53": true, // OpenDNS
	"2400:3200::1": true, "2400:3200:baba::1": true, // AliDNS
	"2402:4e00::":       true,                            // DNSPod
	"2a10:50c0::ad1:ff": true, "2a10:50c0::ad2:ff": true, // AdGuard
	"2606:1a40::": true, "2606:1a40:1::": true, // ControlD
}

func isPublicDNSIP(raw string) bool {
	s := strings.TrimSpace(raw)
	if s == "" {
		return false
	}
	if addr, err := netip.ParseAddr(s); err == nil {
		return publicDNSIPs[addr.Unmap().String()]
	}
	return publicDNSIPs[s]
}

// 知名 CDN 边缘基础设施 ASN（CleanIP 规范：单列为「CDN」，不判原生或广播）
//
// 收录原则：只放 Anycast 边缘加速网络，不放云主机 / IDC —— AWS、Azure、
// DigitalOcean 这类属于机房 IP，混进来会把 VPS 误判成 CDN。
// 全部条目已用 RIPEstat AS-overview 接口逐个核对官方持有者名称。
var cdnASNs = map[int]string{
	13335:  "Cloudflare",
	209242: "Cloudflare WARP",
	20940:  "Akamai",
	16625:  "Akamai",
	54113:  "Fastly",
	19551:  "Imperva",
	60068:  "CDN77",
	199524: "Gcore",
	15133:  "Edgecast",
	202623: "BunnyCDN",
	200325: "BunnyCDN",
	58808:  "Wangsu",
	24139:  "Huashu/ChinaCache",
}

// 全球主流固网家宽 / 本土电信接入 ISP ASN 库（用于三层证据第一层：ASN 类型）
//
// 共 165 个 ASN，覆盖 6 大洲 12 个区域分组。每一条都由 RIPEstat
// AS-overview 接口核验过官方 holder 名称，确保是运营商而非机房。
// 注意：ASN 只是「第一层证据」，最终仍需结合 WHOIS 登记机构与 rDNS 判定；
// 运营商网段内的托管机房会被降级为「ISP段托管」。
var knownCarrierISPASNs = map[int]bool{
	// 中国大陆三大运营商（家宽 / 骨干 / 国际出口）
	4134: true, 4809: true, 23764: true, 4837: true, // 中国电信 Chinanet, 中国电信 CN2, 中国电信 CTGNet, 中国联通 169
	9929: true, 17621: true, 17816: true, 9808: true, // 中国联通 CUII, 联通上海, 联通广东, 中国移动 CMNet
	58453: true, 58807: true, // 中国移动国际 CMI, 中国移动 CMI
	// 港澳台
	4760: true, 4515: true, 9269: true, 9304: true, // 香港电讯 HKT/PCCW, 香港电讯 PCCW, 香港宽频 HKBN, 和记环球 HGC
	9231: true, 17924: true, 38819: true, 3462: true, // 中国移动香港 CMHK, 数码通 SmarTone, 香港移动 CSL, 中华电信 HiNet
	9924: true, 24157: true, 9674: true, 18182: true, // 台湾固网 TFN, 台湾之星 VIBO, 远传 FarEasTone, So-net 台湾
	4780: true, 38841: true, 4609: true, // 数位联合 Seednet, 凯擘 kbro, 澳门电讯 CTM
	// 日本
	4713: true, 2497: true, 2516: true, 17676: true, // NTT OCN, IIJ, KDDI, 软银 SoftBank
	2527: true, 9605: true, 17506: true, 9824: true, // So-net, NTT DoCoMo, Arteria, J:COM
	2518: true, 4685: true, // BIGLOBE, Asahi Net
	// 韩国
	4766: true, 9318: true, 3786: true, 9644: true, // 韩国电信 KT, SK 宽带, LG DACOM, SK 电讯 SKT
	// 新加坡 / 马来西亚
	3758: true, 9506: true, 4657: true, 17547: true, // SingNet, Singtel Fibre, 星和 StarHub, 第一通 M1
	56300: true, 9534: true, 17971: true, 9930: true, // MyRepublic SG, 明讯 Maxis, 马来西亚电讯 TM, TIME dotCom
	// 泰国 / 印尼 / 越南 / 菲律宾
	23969: true, 45758: true, 17552: true, 7470: true, // 泰国 TOT/NT, 泰国 Triple T, True Online, True Internet
	7713: true, 23693: true, 4761: true, 45899: true, // 印尼电信 Telkom, Telkomsel, Indosat, 越南 VNPT
	7552: true, 18403: true, 9299: true, 4775: true, // Viettel, FPT Telecom, PLDT, Globe
	132199: true, // Globe 移动
	// 北美（美国 / 加拿大）
	7922: true, 7018: true, 701: true, 20115: true, // Comcast, AT&T, Verizon, Charter/Spectrum
	7843: true, 10796: true, 33363: true, 22773: true, // Charter, Charter, Charter, Cox
	21928: true, 5650: true, 6128: true, 6167: true, // T-Mobile, Frontier, Cablevision/Altice, Verizon Business
	// 注：AS6939 (Hurricane Electric) 是骨干传输/隧道/机房网，不是家庭接入 ISP，勿入此表（已在 hostingKeywords）。
	22394: true, 209: true, 577: true, // Verizon Wireless, CenturyLink/Lumen, Bell 加拿大
	6327: true, 812: true, 852: true, 5769: true, // Shaw, Rogers, Telus, Videotron
	// 欧洲（英德法意西荷比葡希波等）
	2856: true, 5089: true, 5607: true, 12576: true, // 英国电信 BT, Virgin Media, Sky UK, EE
	13285: true, 5378: true, 3320: true, 3209: true, // TalkTalk, Vodafone UK, 德国电信, Vodafone 德国
	31334: true, 8881: true, 6805: true, 3215: true, // Vodafone/Kabel 德国, 1&1 Versatel, Telefonica 德国, Orange 法国
	12322: true, 15557: true, 5410: true, 3269: true, // Free SAS, SFR, Bouygues, 意大利电信 TIM
	12874: true, 30722: true, 1267: true, 6830: true, // Fastweb, Fastweb/Vodafone IT, Wind Tre, Liberty Global
	1136: true, 33915: true, 3352: true, 12479: true, // KPN, Vodafone NL/Ziggo, Telefonica 西班牙, Orange 西班牙
	12430: true, 3301: true, 1257: true, 2119: true, // Vodafone 西班牙, Telia 瑞典, Tele2 瑞典, Telenor 挪威
	3292: true, 31027: true, 16086: true, 1759: true, // TDC 丹麦, GlobalConnect 丹麦, DNA 芬兰, Telia 芬兰
	3303: true, 6730: true, 8412: true, 25255: true, // Swisscom, Sunrise, T-Mobile 奥地利, 和黄 Drei 奥地利
	5432: true, 6848: true, 5466: true, 2860: true, // Proximus, Telenet, Eir 爱尔兰, NOS 葡萄牙
	3243: true, 6799: true, 5617: true, 12912: true, // MEO 葡萄牙, OTE 希腊, Orange 波兰, T-Mobile 波兰
	29314: true, 34779: true, 12389: true, 8402: true, // Vectra 波兰, T-2 斯洛文尼亚, Rostelecom, Beeline
	25513: true, 9121: true, 16135: true, 15897: true, // MTS, Turk Telekom, Turkcell, Vodafone 土耳其
	8551: true, // Bezeq 以色列
	// 大洋洲（澳 / 新）
	1221: true, 7474: true, 4739: true, 7545: true, // Telstra, Optus, Internode, TPG
	4802: true, 4771: true, 9500: true, 9790: true, // iiNet, Spark 新西兰, One NZ, 2degrees 新西兰
	// 拉丁美洲
	28573: true, 26615: true, 27699: true, 7303: true, // Claro 巴西, TIM 巴西, Vivo/Telefonica 巴西, Telecom Argentina
	10318: true, 22927: true, 8151: true, 28548: true, // Telecom Argentina, Telefonica 阿根廷, Telmex 墨西哥, Cablevision 墨西哥
	13999: true, 6503: true, 6471: true, 7418: true, // Megacable, Axtel, Entel 智利, Telefonica 智利
	22047: true, 3816: true, 13489: true, 10620: true, // VTR 智利, ETB 哥伦比亚, UNE 哥伦比亚, Telmex 哥伦比亚
	// 中东 / 非洲
	25019: true, 5384: true, 24863: true, 36992: true, // 沙特电信 STC, Etisalat 阿联酋, Link Egypt, Etisalat Misr 埃及
	24835: true, 29465: true, 33771: true, 37611: true, // Vodafone 埃及, MTN 尼日利亚, Safaricom 肯尼亚, Afrihost 南非
}

var (
	cdnKeywords = []string{
		"cloudflare", "fastly", "akamai", "cloudfront", "imperva", "incapsula",
		"cdn77", "bunnycdn", "bunny.net", "edgecast", "gcore",
	}
	govKeywords = []string{
		"government", "ministry of", "department of defense", "military",
		"municipal", "prefecture", "state of ",
		"federal government", "federal agency", "federal ministry", "federal bureau", "u.s. federal",
	}
	eduKeywords = []string{
		"university", "college", "institute of technology", "polytechnic",
		"academic", "education", "school district", "cernet", "internet2", "janet", "sinet", "tanet", "harnet",
	}
	hostingKeywords = []string{
		"hosting", "datacenter", "data center", "cloud", "vps", "dedicated", "colocation",
		"server", "digitalocean", "vultr", "choopa", "linode", "amazon", "aws",
		"google llc", "google cloud", "microsoft", "azure", "oracle", "alibaba", "aliyun",
		"tencent", "huawei cloud", "hetzner", "ovh", "contabo", "leaseweb", "psychz",
		"zenlayer", "multacom", "sharktech", "racknerd", "colocrossing", "hostinger",
		"hosthatch", "dmit", "bandwagon", "it7 networks", "xtom", "misaka", "nearoute",
		"akari", "kurun", "ceranetworks", "packethub", "m247", "tzulo", "datapacket",
		"kamatera", "upcloud", "scaleway", "ionos", "frantech", "buyvm", "spartan host",
		"equinix", "coresite", "onedata", "hivelocity", "latitude.sh", "velia.net",
		"ipxo", "cogent", "hurricane electric", "gthost", "greencloud", "datacamp",
	}
	// rDNS 反向域名中的典型家宽接入特征（三层证据之反向解析层）
	rdnsResidentialTokens = []string{
		"dynamic", "dyn-", "cable", "dsl", "adsl", "vdsl", "ftth", "fios", "pppoe",
		"broadband", "cpe-", "pool-", "dhcp", "home.", "dip0.t-ipconnect", "client.comcast",
		"dynamic-ip.hinet", "bbtec.net", "ocn.ne.jp", "spmode.ne.jp", "rr.com", "sbcglobal",
	}
	// rDNS 反向域名中的典型机房/云主机特征
	rdnsServerTokens = []string{
		"amazonaws.com", "googleusercontent.com", "compute.internal", "vultrusercontent",
		"linodeusercontent", "your-server.de", "contaboserver", "ovh.net", "choopa.net",
		"vds.", "vps.", "dedicated.", "cloud.", "host.", "srv-",
	}
	// 常见代理转租/IP经纪关键词（辅助识别「代理商网段」）
	resellerKeywords = []string{
		"ipxo", "proxy", "vpn", "oxylabs", "bright data", "luminati",
		"smartproxy", "netnut", "soax", "iproyal", "geonode", "packetstream",
	}
	nonProfitOrPublicKeywords = []string{
		"foundation", "stiftung", "association", "non-profit", "nonprofit",
		"charity", "consortium", "cooperative", "research", "institute", "academy",
		"museum", "library", "hospital", "university", "college", "school",
		"ministry", "government", "municipal", "verein", "gemeinnuetzig",
	}
	reASNNum        = regexp.MustCompile(`(?i)AS(\d+)`)
	reScamalyticsSc = regexp.MustCompile(`(?i)"score"\s*:\s*"(\d+)"|Fraud Score:\s*(\d+)`)
	reGermanEV      = regexp.MustCompile(`(?i)(?:^|[^a-z])e\.\s*v\.(?:$|[^a-z])`)
)

const (
	torExitListTTL      = 6 * time.Hour
	torExitListFailTTL  = 2 * time.Minute
	torExitListMinAddrs = 10
	torExitListMaxBytes = 512 * 1024
)

type torExitListState struct {
	mu        sync.Mutex
	loaded    bool
	addrs     map[netip.Addr]struct{}
	expiresAt time.Time
	inflight  chan struct{}
}

var torExitCache torExitListState

func resetTorExitListCache() {
	torExitCache.mu.Lock()
	torExitCache.loaded = false
	torExitCache.addrs = nil
	torExitCache.expiresAt = time.Time{}
	torExitCache.mu.Unlock()
}

type ipProfileRetryKey struct{}

func withIPProfileRetries(ctx, from context.Context) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if from != nil {
		if retries, ok := from.Value(ipProfileRetryKey{}).(int); ok {
			return context.WithValue(ctx, ipProfileRetryKey{}, retries)
		}
	}
	return ctx
}

func (e *SharedEnv) getOrFetchIPProfile(ctx context.Context) *IPProfile {
	return e.getOrFetchIPProfileWithRetries(ctx, 0)
}

func (e *SharedEnv) getOrFetchIPProfileWithRetries(ctx context.Context, retries int) *IPProfile {
	retries = normalizeUnlockRetries(retries)
	emptyProfile := func() *IPProfile {
		return &IPProfile{
			IP:             strings.TrimSpace(e.LandingIP),
			LandingCountry: strings.ToUpper(strings.TrimSpace(e.LandingCountry)),
			FraudScore:     -1,
			Attribution:    "-",
			PrimaryType:    "-",
		}
	}
	if (ctx != nil && ctx.Err() != nil) || (e.RootCtx != nil && e.RootCtx.Err() != nil) {
		return emptyProfile()
	}

	for {
		e.ipProfileMu.Lock()
		if e.ipProfileData != nil {
			prof := e.ipProfileData
			e.ipProfileMu.Unlock()
			return prof
		}
		if pending := e.ipProfilePending; pending != nil {
			e.ipProfileMu.Unlock()
			select {
			case <-pending:
				continue
			case <-ctx.Done():
				return emptyProfile()
			}
		}
		pending := make(chan struct{})
		e.ipProfilePending = pending
		e.ipProfileMu.Unlock()

		fetchCtx := ctx
		if fetchCtx == nil {
			fetchCtx = context.Background()
		}
		releaseFetchCtx := func() {}
		if e.RootCtx != nil {
			// 同时受单次尝试超时（ctx）与整轮取消（RootCtx）约束，不能用 RootCtx 覆盖单次超时。
			c, cancel := context.WithCancel(fetchCtx)
			stop := context.AfterFunc(e.RootCtx, cancel)
			releaseFetchCtx = func() { stop(); cancel() }
			fetchCtx = c
		}

		var prof *IPProfile
		timedOut := false
		cacheKey := ipProfileCacheKey(e.LandingIP, e.LandingCountry)
		if e.LandingIP != "" {
			var (
				entry  *cachedIPProfile
				loaded bool
			)
			if existing, ok := ipProfileCache.Load(cacheKey); ok {
				entry, loaded = existing.(*cachedIPProfile), true
			} else if ipProfileCacheCount.Load() < maxIPCacheEntries {
				cand := &cachedIPProfile{done: make(chan struct{})}
				actual, wasLoaded := ipProfileCache.LoadOrStore(cacheKey, cand)
				entry, loaded = actual.(*cachedIPProfile), wasLoaded
				if !wasLoaded {
					ipProfileCacheCount.Add(1)
				}
			}
			if entry != nil {
				deleteProfile := func() {
					if ipProfileCache.CompareAndDelete(cacheKey, entry) {
						ipProfileCacheCount.Add(-1)
					}
				}
				if !loaded {
					go func() {
						// close 必须无条件执行：一旦 panic 跳过它，同出口的后续节点会一直等到自己的
						// 上下文超时才继续（表现为「卡住」而不是崩溃，更难排查）。
						defer close(entry.done)
						defer func() {
							if recovered := recover(); recovered != nil {
								deleteProfile()
								reportSubtaskPanic(recovered)
							}
						}()
						shared := e.RootCtx
						if shared == nil {
							shared = context.Background()
						}
						qctx, cancel := context.WithTimeout(shared, ipProfileBudget)
						defer cancel()
						entry.profile = e.buildIPProfileWithRetries(qctx, retries)
						if entry.profile == nil || errors.Is(qctx.Err(), context.Canceled) || errors.Is(qctx.Err(), context.DeadlineExceeded) || entry.profile.transportAborted {
							// 发起节点的 unlockCtx 取消、传输中止或任何数据源超时时，绝不把残缺画像固化到进程缓存，
							// 也不交给仍在等待的兄弟节点，由兄弟节点使用自身健康连接重新拉取。
							entry.profile = nil
							deleteProfile()
						} else if !cacheableIPProfile(entry.profile) {
							// 缺少长期归属证据时只逐出共享缓存；当前调用仍可拿到这份
							// 半残诊断，避免把“未缓存”误改成“本次结果无效”。
							deleteProfile()
						}
					}()
				}
				select {
				case <-entry.done:
					if fetchCtx.Err() != nil {
						timedOut = true
					} else if entry.profile != nil && (!loaded || !entry.profile.incomplete) {
						// 领衔者可以保留本次半残诊断供同一节点复用；已经加入同一
						// singleflight 的兄弟节点不能拿到它，必须各自重拉。
						prof = entry.profile
					} else if !loaded {
						// 领跑者自身已中止/失败，避免在同一条已损坏的传输上立刻重跑
						prof = emptyProfile()
					}
				case <-fetchCtx.Done():
					timedOut = true
				}
			}
		}
		if timedOut {
			prof = emptyProfile()
		} else if prof == nil {
			prof = e.buildIPProfileWithRetries(fetchCtx, retries)
		}

		e.ipProfileMu.Lock()
		// A completed profile (including a source conflict or a partial diagnosis)
		// is reusable by the other columns of this node. Transport aborts are not
		// complete observations and must be retried on the next call.
		if !timedOut && fetchCtx.Err() == nil && cacheableNodeIPProfile(prof) {
			e.ipProfileData = prof
		}
		e.ipProfilePending = nil
		close(pending)
		e.ipProfileMu.Unlock()
		releaseFetchCtx()
		return prof
	}
}

// validIPPureFraudScore is the single range contract for collection, risk
// classification and optional numeric export. Invalid values remain unknown.
func validIPPureFraudScore(score int) bool {
	return score >= 0 && score <= 100
}

// cacheableNodeIPProfile admits a completed observation to this SharedEnv.
// Unlike the process-wide cache, partial diagnoses and source conflicts are
// useful to the other columns of the same node and must not trigger a refetch
// for every column. A transport abort is never cached here either.
func cacheableNodeIPProfile(p *IPProfile) bool {
	return p != nil && !p.transportAborted && p.Attribution != "" && p.Attribution != "-"
}

// cacheableIPProfile is the admission rule for the process-wide IP profile
// cache. Attribution evidence alone is insufficient: a profile with a
// transport timeout, cancellation, or source conflict is only a partial
// observation and must be retried by a later healthy connection.
func cacheableIPProfile(p *IPProfile) bool {
	if p == nil || p.SourceConflict || p.transportAborted || p.incomplete || p.Attribution == "" || p.Attribution == "-" {
		return false
	}
	hasAnySource := p.HasIPPure || p.HasIPAPI || p.HasIPInfo || p.HasWHOIS || p.HasPrefixOverview ||
		validIPPureFraudScore(p.FraudScore) || p.HasScamalytics || p.HasStopForumSpam || p.HasTorList || isPublicDNSIP(p.IP)
	if !hasAnySource {
		return false
	}
	hasAttrEvidence := (p.LandingCountry != "" && (p.WHOISCountry != "" || p.HasRawBcast)) ||
		isInfraProfile(p) || isPublicDNSIP(p.IP) || cdnASNs[p.ASN] != ""
	return hasAttrEvidence
}

func ipProfileCacheKey(ip, country string) string {
	normIP := whoisCacheKey(ip)
	if normIP == "" {
		normIP = strings.TrimSpace(ip)
	}
	return normIP + "|" + strings.ToUpper(strings.TrimSpace(country))
}

// acceptProfileSourceIP 拒绝缺少或不匹配目标的自查数据；不同协议族的出口不能混用。
func acceptProfileSourceIP(target, reported string) bool {
	reportedIP, err := netip.ParseAddr(strings.TrimSpace(reported))
	if err != nil {
		return false
	}
	if strings.TrimSpace(target) == "" {
		return true
	}
	targetIP, err := netip.ParseAddr(strings.TrimSpace(target))
	return err == nil && targetIP.Unmap() == reportedIP.Unmap()
}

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

func incompleteIPSourceHTTPStatus(code int) bool {
	// 4xx（包括 429）可视为明确的业务拒绝/无数据；5xx、408 和
	// 未知的服务端异常不能证明来源已完整响应。
	return code == http.StatusRequestTimeout || code >= 500
}

// isTransportAbortErr 判断错误是否使本次画像不完整。除本地连接关闭和取消外，
// 不完整的 HTTP body、连接重置和超时也必须计为中止：任何数据源残缺都不能被
// 后续节点当作完整画像复用。
func isTransportAbortErr(ctx context.Context, err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, net.ErrClosed) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.ECONNABORTED) || errors.Is(err, syscall.EPIPE) || errors.Is(err, syscall.ETIMEDOUT) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return true
	}
	// Keep ctx in the signature at call sites: it documents that the error is
	// evaluated against the profile request's lifetime, not a sibling's context.
	_ = ctx
	return false
}

// ipapiCoolingDown 判断该出口 IP 是否仍处于 ip-api 限流冷却窗口内。
func ipapiCoolingDown(exitIP string) bool {
	return exitCooldownActive(&ipapiCooldowns, &ipapiCooldownsCount, exitIP)
}

// noteIPAPICooldown 按 ip-api 的 X-Ttl（窗口重置秒数）设置单出口冷却；缺省/异常值收敛到 5~60 秒。
func noteIPAPICooldown(exitIP string, ttlSec int) {
	noteExitCooldown(&ipapiCooldowns, &ipapiCooldownsCount, exitIP, ttlSec, 60)
}

func exitCooldownActive(m *sync.Map, count *atomic.Int64, exitIP string) bool {
	exitIP = normalizeIPCacheKey(exitIP)
	if exitIP == "" {
		return false
	}
	v, ok := m.Load(exitIP)
	if !ok {
		return false
	}
	until := v.(time.Time)
	if time.Now().Before(until) {
		return true
	}
	if m.CompareAndDelete(exitIP, until) {
		count.Add(-1)
	}
	return false
}

func noteExitCooldown(m *sync.Map, count *atomic.Int64, exitIP string, ttlSec, maxSec int) {
	exitIP = normalizeIPCacheKey(exitIP)
	if exitIP == "" {
		return
	}
	if ttlSec <= 0 {
		ttlSec = 30
	}
	if maxSec < 5 {
		maxSec = 60
	}
	ttlSec = min(max(ttlSec, 5), maxSec)
	now := time.Now()
	if _, exists := m.Load(exitIP); !exists && count.Load() >= maxIPCacheEntries {
		m.Range(func(k, v any) bool {
			if until, ok := v.(time.Time); ok && !now.Before(until) {
				if m.CompareAndDelete(k, v) {
					count.Add(-1)
				}
			}
			return true
		})
		if count.Load() >= maxIPCacheEntries {
			return
		}
	}
	if _, loaded := m.Swap(exitIP, now.Add(time.Duration(ttlSec)*time.Second)); !loaded {
		count.Add(1)
	}
}

func parseRetryAfterSec(h http.Header) int {
	if h == nil {
		return 0
	}
	v := strings.TrimSpace(h.Get("Retry-After"))
	if v == "" {
		return 0
	}
	if sec, err := strconv.Atoi(v); err == nil && sec > 0 {
		return sec
	}
	if t, err := http.ParseTime(v); err == nil {
		if d := time.Until(t); d > 0 {
			return int(d.Round(time.Second) / time.Second)
		}
	}
	return 0
}

// IP 画像的重试只针对瞬时传输错误；HTTP 429/503 等明确状态不重试，成功来源也不因其他源失败而重拉。
func isTransientIPError(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) || errors.Is(err, net.ErrClosed) || errors.Is(err, syscall.ECONNREFUSED) {
		return false
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.ECONNABORTED) || errors.Is(err, syscall.EPIPE) || errors.Is(err, syscall.ETIMEDOUT) {
		return true
	}
	var netErr net.Error
	if errors.As(err, &netErr) && (netErr.Timeout() || netErr.Temporary()) {
		return true
	}
	return false
}

func retryIPRequest(ctx context.Context, request func() (int, http.Header, []byte, string, bool, error)) (int, http.Header, []byte, string, bool, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	retries, _ := ctx.Value(ipProfileRetryKey{}).(int)
	for attempt := 0; ; attempt++ {
		code, hdr, body, finalURL, truncated, err := request()
		if err == nil || code >= 300 || !isTransientIPError(err) || attempt >= retries || ctx.Err() != nil {
			return code, hdr, body, finalURL, truncated, err
		}
		timer := time.NewTimer(time.Duration(attempt+1) * 250 * time.Millisecond)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return code, hdr, body, finalURL, truncated, err
		}
	}
}

// doIPRequestRead 是仅用于 IP 画像的完整响应读取包装。通用解锁探测仍
// 使用 doRequestRead，避免 H-04 的缓存保护改变其他平台的响应语义。
func doIPRequestRead(ctx context.Context, client *http.Client, method, targetURL string, headers map[string]string, reqBody io.Reader, maxBytes int64) (int, []byte, string, error) {
	code, _, body, finalURL, err := doIPRequestReadHeaders(ctx, client, method, targetURL, headers, reqBody, maxBytes)
	return code, body, finalURL, err
}

func doIPRequestReadHeaders(ctx context.Context, client *http.Client, method, targetURL string, headers map[string]string, reqBody io.Reader, maxBytes int64) (int, http.Header, []byte, string, error) {
	code, hdr, body, finalURL, truncated, err := retryIPRequest(ctx, func() (int, http.Header, []byte, string, bool, error) {
		return doRequestReadHeadersTruncated(ctx, client, method, targetURL, headers, reqBody, maxBytes)
	})
	if err == nil && truncated {
		err = fmt.Errorf("response body exceeds %d bytes", maxBytes)
	}
	return code, hdr, body, finalURL, err
}

// fetchIPAPI 与 doIPRequestRead 类似，但额外返回响应头以读取 ip-api 官方限流配额 X-Rl / X-Ttl。
// 不显式设置 Accept-Encoding，让 http.Transport 自动协商并解压 gzip。
func fetchIPAPI(ctx context.Context, cli *http.Client, targetURL string) (int, http.Header, []byte, error) {
	code, hdr, body, _, _, err := retryIPRequest(ctx, func() (int, http.Header, []byte, string, bool, error) {
		code, hdr, body, err := fetchIPAPIOnce(ctx, cli, targetURL)
		return code, hdr, body, "", false, err
	})
	return code, hdr, body, err
}

func fetchIPAPIOnce(ctx context.Context, cli *http.Client, targetURL string) (int, http.Header, []byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return 0, nil, nil, err
	}
	req.Header.Set("User-Agent", defaultDesktopUA)
	req.Header.Set("Accept", "application/json")
	resp, err := cli.Do(req)
	if err != nil {
		return 0, nil, nil, err
	}
	defer resp.Body.Close()
	const maxBodyBytes = 16 * 1024
	body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes+1))
	if readErr != nil {
		return resp.StatusCode, resp.Header, body, readErr
	}
	if len(body) > maxBodyBytes {
		return resp.StatusCode, resp.Header, body[:maxBodyBytes], fmt.Errorf("ip-api response exceeds %d bytes", maxBodyBytes)
	}
	return resp.StatusCode, resp.Header, body, nil
}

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

// EvaluateCleanIPModel 计算正交多维出口 IP 分类（单列单义，方便 Excel 直接下拉筛选）
func EvaluateCleanIPModel(p *IPProfile) {
	if p == nil {
		return
	}

	validCov, totalCov, generalCov := riskCoverageCounts(p)
	p.CoverageValid = validCov
	p.CoverageTotal = totalCov

	isBogon := checkIsBogon(p.IP)

	allText := strings.ToLower(strings.Join([]string{
		p.ASOrg, p.ISPName, p.OrgName, p.WHOISNetName, p.WHOISDescr, p.ReverseDNS,
	}, " | "))

	// -------------------------------------------------------------------------
	// 第一步：识别特殊基础设施（公共 DNS 与 CDN）
	// 核心归属记「不适用」（Anycast 基础设施不比较登记国），接入用途单列「公共DNS」/「CDN」，消除双写。
	// -------------------------------------------------------------------------
	if isPublicDNSIP(p.IP) {
		p.Attribution = AttrNA
		p.PrimaryType = TypePublicDNS
		p.SubnetFeature = "正常"
		p.AnonLabel = "无"
		p.AbuseLabel = "无"
		return
	}

	isCDN, isPrivacyRelay := checkCDNAndRelay(p, allText)
	if isCDN {
		p.Attribution = AttrNA
		p.PrimaryType = TypeCDN
		p.SubnetFeature = "正常"
		if isPrivacyRelay {
			p.AnonLabel = "隐私中继"
		} else {
			p.AnonLabel = "无"
		}
		p.AbuseLabel = "无"
		return
	}

	// -------------------------------------------------------------------------
	// 第二步：判定核心归属（Bogon / 原生 / 广播 / 未知）
	// 路由合法性（Bogon）属于归属层，不污染滥用信号列。
	// -------------------------------------------------------------------------
	if isBogon {
		p.Attribution = AttrBogon
	} else if p.LandingCountry != "" && p.WHOISCountry != "" {
		if strings.EqualFold(p.LandingCountry, p.WHOISCountry) {
			p.Attribution = AttrNative
		} else {
			p.Attribution = AttrBroadcast
		}
	} else if p.HasRawBcast && p.LandingCountry != "" {
		if p.RawBroadcast {
			p.Attribution = AttrBroadcast
		} else {
			p.Attribution = AttrNative
		}
	} else {
		p.Attribution = AttrUnknown
	}

	// -------------------------------------------------------------------------
	// 第三步：三层证据判定接入用途 + 网段特征（两者独立成列）
	// -------------------------------------------------------------------------
	asnIsCarrier := knownCarrierISPASNs[p.ASN]
	hasServerRDNS := containsAnyLabelToken(p.ReverseDNS, rdnsServerTokens)
	hasResRDNS := containsAnyToken(p.ReverseDNS, rdnsResidentialTokens)
	orgHasHosting := containsAnyWordToken(strings.ToLower(p.OrgName+" "+p.WHOISDescr+" "+p.ASOrg), hostingKeywords)
	isGov := containsAnyWordToken(allText, govKeywords) || isGovRDNS(p.ReverseDNS)
	isEdu := containsAnyWordToken(allText, eduKeywords) || isEduRDNS(p.ReverseDNS)
	// HasIPAPI=True但 hosting 字段缺失时，不能把零值 bool 当成显式 false。
	// 没有 ip-api 的 profile 仍可依据其他正面证据分类。
	hostingKnown := p.RawHosting || p.HasRawHosting || !p.HasIPAPI

	switch {
	case isGov && hostingKnown && !p.RawHosting:
		p.PrimaryType = TypeGovernment
		p.SubnetFeature = "正常"

	case isEdu && hostingKnown && !p.RawHosting:
		p.PrimaryType = TypeEducation
		p.SubnetFeature = "正常"

	case p.RawHosting || hasServerRDNS || orgHasHosting:
		p.PrimaryType = TypeHosting
		// 检测「运营商网段托管服务器 / 伪静态家宽」分歧
		if asnIsCarrier || p.RawRes {
			p.SubnetFeature = "ISP段托管"
		} else {
			p.SubnetFeature = "正常"
		}

	case p.RawMobile:
		p.PrimaryType = TypeMobile
		p.SubnetFeature = "正常"

	case p.RawRes || asnIsCarrier || hasResRDNS:
		p.PrimaryType = TypeResidential
		// 检测运营商 ASN 下划拨给第三方组织的子网（非营利/学术/公共机构标「非ISP子段」，其余标「代理商网段」）
		if badge := detectThirdPartySubnetOrg(p); badge != "" {
			p.SubnetFeature = badge
		} else {
			p.SubnetFeature = "正常"
		}

	case p.HasIPAPI && hostingKnown && !p.RawHosting && (p.OrgName != "" || p.ASOrg != ""):
		p.PrimaryType = TypeBusiness
		p.SubnetFeature = "正常"

	default:
		// 缺少正面用途证据时保留未知，绝不把「没查到」默认报成「机房」。
		p.PrimaryType = TypeUnknown
		p.SubnetFeature = "未知"
	}

	// -------------------------------------------------------------------------
	// 第四步：拆分匿名属性与滥用信号（互不污染：欺诈分绝不推导代理，泛化「代理」不进新匿名列）
	// -------------------------------------------------------------------------
	ippureFraud := -1
	if validIPPureFraudScore(p.FraudScore) {
		ippureFraud = p.FraudScore
	}
	scamFraud := -1
	if p.HasScamalytics && p.ScamalyticsScore >= 0 && p.ScamalyticsScore <= 100 {
		scamFraud = p.ScamalyticsScore
	}
	sfsHit := p.HasStopForumSpam && p.SFSAppears && p.SFSFrequency >= 3
	sfsHighAbuse := p.HasStopForumSpam && p.SFSAppears && p.SFSFrequency >= 20
	hasResellerText := containsAnyWordToken(allText, resellerKeywords)
	corroboratedResProxy := hasResellerText || (p.RawProxy && (sfsHit || ippureFraud >= 40 || scamFraud >= 40))

	isTor := p.InTorList || p.SFSTorExit ||
		strings.Contains(allText, "tor-exit") || strings.Contains(allText, "torproject") ||
		strings.HasPrefix(p.ReverseDNS, "tor-")

	switch {
	case isTor:
		p.AnonLabel = "Tor"
	case isPrivacyRelay:
		p.AnonLabel = "隐私中继"
	case (p.PrimaryType == TypeResidential || p.PrimaryType == TypeMobile) && corroboratedResProxy:
		p.AnonLabel = "住宅代理"
	case p.RawProxy || hasResellerText:
		p.AnonLabel = "疑似代理"
	default:
		if generalCov >= 2 {
			p.AnonLabel = "无"
		} else {
			p.AnonLabel = "未核全"
		}
	}

	// 滥用信号：高频举报（>=20）或两源印证（如高分+次高分 / 高分+SFS 举报）才标「高危滥用」；
	// 单独 3<=freq<20 标「滥用举报」；仅单一来源高分（>=85）标「单源高分」。
	corroboratedHighAbuse := sfsHighAbuse ||
		(ippureFraud >= 75 && scamFraud >= 50) ||
		(scamFraud >= 75 && ippureFraud >= 50) ||
		((ippureFraud >= 75 || scamFraud >= 75) && sfsHit)

	switch {
	case corroboratedHighAbuse:
		p.AbuseLabel = "高危滥用"
	case sfsHit:
		p.AbuseLabel = "滥用举报"
	case ippureFraud >= 85 || scamFraud >= 85:
		p.AbuseLabel = "单源高分"
	default:
		if generalCov >= 2 {
			p.AbuseLabel = "无"
		} else {
			p.AbuseLabel = "未核全"
		}
	}
}

func checkCDNAndRelay(p *IPProfile, allText string) (isCDN, isRelay bool) {
	if strings.Contains(allText, "icloud private relay") || strings.Contains(p.ReverseDNS, "mask.icloud.com") {
		return true, true
	}
	if p.ASN == 209242 {
		return true, true
	}
	if _, ok := cdnASNs[p.ASN]; ok {
		if p.ASN == 13335 && containsAnyWordToken(allText, []string{"cloudflare warp", "cloudflarewarp"}) {
			return true, true
		}
		return true, false
	}
	if strings.Contains(p.ReverseDNS, ".cloudfront.net") || containsAnyWordToken(allText, cdnKeywords) {
		if containsAnyWordToken(allText, []string{"cloudflare warp", "cloudflarewarp"}) {
			return true, true
		}
		return true, false
	}
	return false, false
}

// detectThirdPartySubnetOrg 检查运营商 ASN 下该子网是否登记给非运营商自身的第三方组织。
// 命中代理商关键词或第三方商业公司返回「代理商网段」；非营利/学术/公共机构（如 Artikel10 e.V.、基金会、医院）返回中性「非ISP子段」。
func detectThirdPartySubnetOrg(p *IPProfile) string {
	org := strings.ToLower(strings.TrimSpace(p.OrgName))
	isp := strings.ToLower(strings.TrimSpace(p.ISPName))
	asOrg := strings.ToLower(strings.TrimSpace(p.ASOrg))
	if org == "" {
		return ""
	}
	if containsAnyWordToken(org, resellerKeywords) {
		return "代理商网段"
	}
	// 若 Org 与 ISP / ASOrg 无交集词根（例如 ISP="Cox Communications Inc."，Org="Chiron Software LLC"）
	ref := isp
	if ref == "" {
		ref = asOrg
	}
	if ref == "" || org == ref || strings.Contains(org, ref) || strings.Contains(ref, org) {
		return ""
	}
	orgTokens := significantWords(org)
	refTokens := significantWords(ref)
	if len(orgTokens) == 0 || len(refTokens) == 0 {
		return ""
	}
	for _, w := range orgTokens {
		if slices.Contains(refTokens, w) {
			return ""
		}
	}
	if reGermanEV.MatchString(org) || containsAnyWordToken(org, nonProfitOrPublicKeywords) || isGovRDNS(p.ReverseDNS) || isEduRDNS(p.ReverseDNS) {
		return "非ISP子段"
	}
	return "代理商网段"
}

var ignoredCorpWords = map[string]bool{
	"inc": true, "llc": true, "ltd": true, "co": true, "corp": true, "corporation": true,
	"company": true, "limited": true, "plc": true, "gmbh": true, "sa": true, "bv": true,
	"telecom": true, "communications": true, "network": true, "networks": true, "internet": true,
	"services": true, "group": true, "holdings": true, "technology": true, "technologies": true,
}

func significantWords(s string) []string {
	cleaned := strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			return r
		}
		return ' '
	}, s)
	var out []string
	for _, f := range strings.Fields(cleaned) {
		if len(f) >= 3 && !ignoredCorpWords[f] {
			out = append(out, f)
		}
	}
	return out
}

var (
	cgnatPrefix     = netip.MustParsePrefix("100.64.0.0/10")
	benchmarkPrefix = netip.MustParsePrefix("198.18.0.0/15")
	reservedV4      = netip.MustParsePrefix("240.0.0.0/4")
)

func checkIsBogon(ipStr string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(ipStr))
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	return !addr.IsGlobalUnicast() || addr.IsPrivate() || addr.IsLinkLocalUnicast() ||
		cgnatPrefix.Contains(addr) || benchmarkPrefix.Contains(addr) || reservedV4.Contains(addr)
}

func containsAnyToken(haystack string, tokens []string) bool {
	if haystack == "" {
		return false
	}
	for _, t := range tokens {
		if strings.Contains(haystack, t) {
			return true
		}
	}
	return false
}

func isWordChar(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9')
}

// containsAnyWordToken 按单词边界匹配关键词，避免 "aws" 命中 "Dawson"、
// "server" 命中 "Observer" 等子串误判；带尾部空格的短语按左边界 + 完整短语匹配。
func containsAnyWordToken(haystack string, tokens []string) bool {
	if haystack == "" {
		return false
	}
	for _, t := range tokens {
		if t == "" {
			continue
		}
		checkLeft := isWordChar(t[0])
		checkRight := isWordChar(t[len(t)-1])
		idx := 0
		for {
			i := strings.Index(haystack[idx:], t)
			if i < 0 {
				break
			}
			start := idx + i
			end := start + len(t)
			leftOK := !checkLeft || start == 0 || !isWordChar(haystack[start-1])
			rightOK := !checkRight || end == len(haystack) || !isWordChar(haystack[end])
			if leftOK && rightOK {
				return true
			}
			idx = start + 1
		}
	}
	return false
}

func isGovRDNS(rdns string) bool {
	r := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(rdns)), ".")
	if strings.HasSuffix(r, ".gov") || strings.HasSuffix(r, ".mil") {
		return true
	}
	parts := strings.Split(r, ".")
	return len(parts) >= 3 && (parts[len(parts)-2] == "gov" || parts[len(parts)-2] == "mil") && len(parts[len(parts)-1]) == 2
}

func isEduRDNS(rdns string) bool {
	r := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(rdns)), ".")
	if strings.HasSuffix(r, ".edu") {
		return true
	}
	parts := strings.Split(r, ".")
	return len(parts) >= 3 && (parts[len(parts)-2] == "edu" || parts[len(parts)-2] == "ac") && len(parts[len(parts)-1]) == 2
}

// containsAnyLabelToken 与 containsAnyToken 类似，但对「以点结尾的单标签词」
// （如 host. / vps. / cloud. / vds. / dedicated.）要求其出现在域名标签的起始边界，
// 避免 Afrihost 这类正规运营商域名（afrihost.co.za 内含 "host."）被误判为机房。
func containsAnyLabelToken(haystack string, tokens []string) bool {
	if haystack == "" {
		return false
	}
	for _, t := range tokens {
		base := strings.TrimSuffix(t, ".")
		needsBoundary := strings.HasSuffix(t, ".") && base != "" && !strings.Contains(base, ".")
		if !needsBoundary {
			if strings.Contains(haystack, t) {
				return true
			}
			continue
		}
		idx := 0
		for {
			i := strings.Index(haystack[idx:], t)
			if i < 0 {
				break
			}
			pos := idx + i
			if pos == 0 || haystack[pos-1] == '.' || haystack[pos-1] == '/' || haystack[pos-1] == ' ' {
				return true
			}
			idx = pos + 1
		}
	}
	return false
}

// ======================= 注册给解锁检测调度的各列输出函数 =======================

// errIPIntelUnavailable 表示情报源全部失败/限流（并非单次尝试真的耗尽了时间窗）。
// 不用伪 context.DeadlineExceeded，避免被误计为「超时」并触发对已达限流出口的无谓重试。
var errIPIntelUnavailable = errors.New("IP 情报源均不可用，未确认")

func detectIPNative(ctx context.Context, env *SharedEnv) Result {
	prof := env.getOrFetchIPProfile(ctx)
	if prof != nil && prof.SourceConflict {
		return Result{RawValue: AttrUnknown, Reason: "ip_source_conflict", Evidence: "IP 情报源报告不同出口，无法确认归属"}
	}
	if prof == nil || prof.Attribution == "" || prof.Attribution == "-" {
		return Result{RawValue: "-", Err: errIPIntelUnavailable}
	}
	return Result{RawValue: prof.Attribution}
}

func detectIPUsage(ctx context.Context, env *SharedEnv) Result {
	prof := env.getOrFetchIPProfile(ctx)
	if prof != nil && prof.SourceConflict {
		return Result{RawValue: TypeUnknown, Reason: "ip_source_conflict", Evidence: "IP 情报源报告不同出口，无法确认归属"}
	}
	if prof == nil || prof.PrimaryType == "" || prof.PrimaryType == "-" {
		return Result{RawValue: "-", Err: errIPIntelUnavailable}
	}
	return Result{RawValue: prof.PrimaryType}
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// riskCoverageCounts 按协议族动态计算风险源覆盖率（IPv4 满分 5，IPv6 不含 ippure 与 torlist 默认满分 3）。
// general 仅统计通用代理/欺诈/滥用源（不含 torlist），防止单独的 torlist(hit=false) 凑数判成「无」。
func riskCoverageCounts(p *IPProfile) (valid, total, general int) {
	isIPv6 := false
	if addr, err := netip.ParseAddr(strings.TrimSpace(p.IP)); err == nil {
		isIPv6 = addr.Unmap().Is6()
	}
	hasPure := validIPPureFraudScore(p.FraudScore)
	hasScam := p.HasScamalytics && p.ScamalyticsScore >= 0 && p.ScamalyticsScore <= 100
	hasAPI := p.HasIPAPIRisk
	hasSFS := p.HasStopForumSpam
	hasTor := p.HasTorList
	general = boolToInt(hasPure) + boolToInt(hasScam) + boolToInt(hasAPI) + boolToInt(hasSFS)
	valid = general + boolToInt(hasTor)
	if isIPv6 {
		total = 3 + boolToInt(hasPure) + boolToInt(hasTor)
	} else {
		total = 5
	}
	return valid, total, general
}

func isInfraProfile(p *IPProfile) bool {
	return p.PrimaryType == TypeCDN || p.PrimaryType == TypePublicDNS
}

func profileUnavailable(prof *IPProfile) bool {
	return prof == nil || prof.Attribution == "" || prof.Attribution == "-" || (prof.IP == "" && prof.ASN == 0)
}

func detectIPSubnet(ctx context.Context, env *SharedEnv) Result {
	prof := env.getOrFetchIPProfile(ctx)
	if prof != nil && prof.SourceConflict {
		return Result{RawValue: "未知", Reason: "ip_source_conflict", Evidence: "IP 情报源报告不同出口，无法确认网段特征"}
	}
	if profileUnavailable(prof) {
		return Result{RawValue: "-", Err: errIPIntelUnavailable}
	}
	val := prof.SubnetFeature
	if val == "" {
		val = "未知"
	}
	return Result{RawValue: val}
}

func detectIPAnon(ctx context.Context, env *SharedEnv) Result {
	prof := env.getOrFetchIPProfile(ctx)
	if prof != nil && prof.SourceConflict {
		return Result{RawValue: "-", Reason: "ip_source_conflict", Evidence: "IP 情报源报告不同出口，无法确认匿名属性"}
	}
	if profileUnavailable(prof) {
		return Result{RawValue: "-", Err: errIPIntelUnavailable}
	}
	ev, flagged := riskEvidenceWithFlagCount(prof)
	_, _, general := riskCoverageCounts(prof)
	val := prof.AnonLabel
	if val == "" {
		if general >= 2 {
			val = "无"
		} else {
			val = "未核全"
		}
	}
	switch val {
	case "Tor", "隐私中继", "住宅代理", "疑似代理":
		if ev == "" {
			ev = "heuristic"
		}
		return Result{RawValue: val, Reason: "anon_signal", Evidence: ev}
	case "无":
		if isInfraProfile(prof) {
			return Result{RawValue: "无", Reason: "infra_exempt", Evidence: "基础设施单列（未叠加代理标签）: " + ev}
		}
		if flagged > 0 {
			return Result{RawValue: "无", Reason: "risk_clear", Evidence: "未发现代理或隐私中继证据；上方各源命中不自动推导匿名标签: " + ev}
		}
		return Result{RawValue: "无", Reason: "risk_clear", Evidence: "风险源确认无命中: " + ev}
	default:
		reason := "risk_partial"
		if general == 0 {
			reason = "risk_source_missing"
		}
		msg := fmt.Sprintf("通用风险源不足（%d/2），暂不判「无」", general)
		if ev != "" {
			msg += ": " + ev
		}
		return Result{RawValue: "未核全", Reason: reason, Evidence: msg}
	}
}

func detectIPAbuse(ctx context.Context, env *SharedEnv) Result {
	prof := env.getOrFetchIPProfile(ctx)
	if prof != nil && prof.SourceConflict {
		return Result{RawValue: "-", Reason: "ip_source_conflict", Evidence: "IP 情报源报告不同出口，无法确认滥用信号"}
	}
	if profileUnavailable(prof) {
		return Result{RawValue: "-", Err: errIPIntelUnavailable}
	}
	ev, flagged := riskEvidenceWithFlagCount(prof)
	_, _, general := riskCoverageCounts(prof)
	val := prof.AbuseLabel
	if val == "" {
		if general >= 2 {
			val = "无"
		} else {
			val = "未核全"
		}
	}
	switch val {
	case "高危滥用", "滥用举报", "单源高分":
		return Result{RawValue: val, Reason: "abuse_signal", Evidence: ev}
	case "无":
		if isInfraProfile(prof) {
			hasAny := validIPPureFraudScore(prof.FraudScore) || (prof.HasScamalytics && prof.ScamalyticsScore >= 0 && prof.ScamalyticsScore <= 100) || prof.HasIPAPIRisk || prof.HasStopForumSpam
			hasFlagged := (validIPPureFraudScore(prof.FraudScore) && prof.FraudScore >= 85) || (prof.HasScamalytics && prof.ScamalyticsScore >= 85) || (prof.HasStopForumSpam && prof.SFSAppears && prof.SFSFrequency >= 3) || prof.RawProxy
			if hasFlagged || !hasAny {
				return Result{RawValue: "无", Reason: "infra_exempt", Evidence: "基础设施单列（未叠加滥用标签）: " + ev}
			}
		}
		if flagged > 0 {
			return Result{RawValue: "无", Reason: "risk_clear", Evidence: "未满足当前滥用标签的升级条件；上方各源命中仅作诊断证据: " + ev}
		}
		return Result{RawValue: "无", Reason: "risk_clear", Evidence: "风险源确认无命中: " + ev}
	default:
		reason := "risk_partial"
		if general == 0 {
			reason = "risk_source_missing"
		}
		msg := fmt.Sprintf("通用风险源不足（%d/2），暂不判「无」", general)
		if ev != "" {
			msg += ": " + ev
		}
		return Result{RawValue: "未核全", Reason: reason, Evidence: msg}
	}
}

func detectIPCoverage(ctx context.Context, env *SharedEnv) Result {
	prof := env.getOrFetchIPProfile(ctx)
	if prof != nil && prof.SourceConflict {
		return Result{RawValue: "-", Reason: "ip_source_conflict", Evidence: "IP 情报源报告不同出口，无法统计覆盖"}
	}
	if profileUnavailable(prof) {
		return Result{RawValue: "-", Err: errIPIntelUnavailable}
	}
	valid, total, _ := riskCoverageCounts(prof)
	ev := riskEvidence(prof)
	return Result{RawValue: fmt.Sprintf("%d/%d源", valid, total), Evidence: ev}
}

func detectIPPureScore(ctx context.Context, env *SharedEnv) Result {
	prof := env.getOrFetchIPProfile(ctx)
	if prof == nil || prof.SourceConflict || prof.Attribution == "" || prof.Attribution == "-" || !validIPPureFraudScore(prof.FraudScore) {
		return Result{RawValue: "", AllowEmpty: true}
	}
	return Result{RawValue: strconv.Itoa(prof.FraudScore), AllowEmpty: true, Evidence: fmt.Sprintf("ippure(fraud=%d)", prof.FraudScore)}
}

func detectIPScamScore(ctx context.Context, env *SharedEnv) Result {
	prof := env.getOrFetchIPProfile(ctx)
	if prof == nil || prof.SourceConflict || prof.Attribution == "" || prof.Attribution == "-" ||
		!prof.HasScamalytics || prof.ScamalyticsScore < 0 || prof.ScamalyticsScore > 100 {
		return Result{RawValue: "", AllowEmpty: true}
	}
	return Result{RawValue: strconv.Itoa(prof.ScamalyticsScore), AllowEmpty: true, Evidence: fmt.Sprintf("scamalytics(fraud=%d)", prof.ScamalyticsScore)}
}

func detectIPASN(ctx context.Context, env *SharedEnv) Result {
	prof := env.getOrFetchIPProfile(ctx)
	if prof == nil || prof.SourceConflict || prof.Attribution == "" || prof.Attribution == "-" {
		return Result{RawValue: "", AllowEmpty: true}
	}
	org := strings.TrimSpace(prof.ASOrg)
	if org == "" {
		org = strings.TrimSpace(prof.ISPName)
	}
	if org == "" {
		org = strings.TrimSpace(prof.OrgName)
	}
	var ev string
	if prof.HasPrefixOverview {
		ev = "ripestat_prefix_overview"
	}
	switch {
	case prof.ASN > 0 && org != "":
		return Result{RawValue: fmt.Sprintf("AS%d %s", prof.ASN, org), AllowEmpty: true, Evidence: ev}
	case prof.ASN > 0:
		return Result{RawValue: fmt.Sprintf("AS%d", prof.ASN), AllowEmpty: true, Evidence: ev}
	case org != "":
		return Result{RawValue: org, AllowEmpty: true, Evidence: ev}
	default:
		return Result{RawValue: "", AllowEmpty: true}
	}
}

// riskEvidence 返回可读的分源证据与计票摘要（供 -debug trace 审计）。
// flagged 是“单个来源达到诊断阈值”的计数，不是最终标签的印证数；
// 调用方必须据此避免把 flagged>0 与“确认无命中”混为一谈。
// 单独的 torlist(hit=false) 不足以证明「无代理/无滥用」；调用方仍需保留自己的保守缺项处理。
func riskEvidence(p *IPProfile) string {
	evidence, _ := riskEvidenceWithFlagCount(p)
	return evidence
}

func riskEvidenceWithFlagCount(p *IPProfile) (string, int) {
	var parts []string
	generalSources := 0
	flagged := 0
	if validIPPureFraudScore(p.FraudScore) {
		parts = append(parts, fmt.Sprintf("ippure(fraud=%d)", p.FraudScore))
		generalSources++
		if p.FraudScore >= 75 {
			flagged++
		}
	}
	if p.HasScamalytics && p.ScamalyticsScore >= 0 && p.ScamalyticsScore <= 100 {
		parts = append(parts, fmt.Sprintf("scamalytics(fraud=%d)", p.ScamalyticsScore))
		generalSources++
		if p.ScamalyticsScore >= 75 {
			flagged++
		}
	}
	if p.HasIPAPIRisk {
		parts = append(parts, fmt.Sprintf("ip-api(proxy=%t)", p.RawProxy))
		generalSources++
		if p.RawProxy {
			flagged++
		}
	}
	if p.HasStopForumSpam {
		sfsPart := fmt.Sprintf("stopforumspam(appears=%t,freq=%d", p.SFSAppears, p.SFSFrequency)
		if p.SFSTorExit {
			sfsPart += ",torexit"
		}
		sfsPart += ")"
		parts = append(parts, sfsPart)
		generalSources++
		if (p.SFSAppears && p.SFSFrequency >= 3) || p.SFSTorExit {
			flagged++
		}
	}
	torHit := p.HasTorList && p.InTorList
	if p.HasTorList {
		parts = append(parts, fmt.Sprintf("torlist(hit=%t)", p.InTorList))
		if torHit {
			flagged++
		}
	}
	if p.PrimaryType == TypeCDN {
		parts = append(parts, "infra(CDN)")
	} else if p.PrimaryType == TypePublicDNS {
		parts = append(parts, "infra(PublicDNS)")
	}
	totalSources := generalSources
	if p.HasTorList {
		totalSources++
	}
	summary := strings.Join(parts, ", ")
	if totalSources > 0 {
		summary += fmt.Sprintf(" | sources=%d, flagged=%d", totalSources, flagged)
	}
	return summary, flagged
}
