package unlock

import (
	"net/netip"
	"strings"
)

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
