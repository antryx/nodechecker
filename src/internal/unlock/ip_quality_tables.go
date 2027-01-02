package unlock

import (
	"net/netip"
	"regexp"
	"strings"
	"time"
)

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
