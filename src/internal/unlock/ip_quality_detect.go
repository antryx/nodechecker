package unlock

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
)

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
		} else if strings.HasPrefix(ev, "coverage=") {
			ev = "heuristic | " + ev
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

// riskEvidence 返回可读的分源证据与计票摘要（供 -debug trace 审计）。
// flagged 是“单个来源达到诊断阈值”的计数，不是最终标签的印证数；
// 调用方必须据此避免把 flagged>0 与“确认无命中”混为一谈。
// 单独的 torlist(hit=false) 不足以证明「无代理/无滥用」；调用方仍需保留自己的保守缺项处理。
func riskEvidence(p *IPProfile) string {
	evidence, _ := riskEvidenceWithFlagCount(p)
	return evidence
}

// appendRiskCoverageEvidence 只为可归属的出口补充诊断覆盖；不请求数据，也不写入 CSV。
func appendRiskCoverageEvidence(evidence string, p *IPProfile) string {
	if p == nil || p.SourceConflict || strings.Contains(evidence, "coverage=") {
		return evidence
	}
	if _, err := netip.ParseAddr(strings.TrimSpace(p.IP)); err != nil {
		return evidence
	}
	valid, total, _ := riskCoverageCounts(p)
	if evidence == "" {
		return fmt.Sprintf("coverage=%d/%d", valid, total)
	}
	return fmt.Sprintf("%s | coverage=%d/%d", evidence, valid, total)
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
	return appendRiskCoverageEvidence(summary, p), flagged
}
