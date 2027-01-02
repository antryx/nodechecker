package unlock

import (
	"net/netip"
	"slices"
	"strings"
)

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
