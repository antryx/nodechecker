package unlock

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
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
// 公开输出有观测证据支撑的正交单值列：核心归属、接入用途、网段特征、匿名属性、滥用信号。
// 核验覆盖与底层原始评分在诊断中可见；底层评分仍参与风险判定。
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
}
