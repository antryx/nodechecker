package unlock

import (
	"context"
	"strings"
	"testing"
)

func TestRiskClearEvidenceDoesNotClaimNoHitsWhenThresholdFlagExists(t *testing.T) {
	newProfile := func(score int) *IPProfile {
		p := &IPProfile{
			IP: "203.0.113.50", LandingCountry: "US", WHOISCountry: "US",
			HasIPPure: true, HasIPAPI: true, HasIPAPIRisk: true, HasWHOIS: true,
			FraudScore: score,
		}
		EvaluateCleanIPModel(p)
		return p
	}

	t.Run("anon_high_fraud_is_not_a_proxy_label", func(t *testing.T) {
		p := newProfile(97)
		anon := detectIPAnon(context.Background(), &SharedEnv{ipProfileData: p})
		if anon.RawValue != "无" || anon.Reason != "risk_clear" {
			t.Fatalf("unexpected anon result: %+v", anon)
		}
		if !strings.Contains(anon.Evidence, "ippure(fraud=97)") || !strings.Contains(anon.Evidence, "flagged=1") {
			t.Fatalf("missing original evidence: %q", anon.Evidence)
		}
		if strings.Contains(anon.Evidence, "风险源确认无命中") ||
			!strings.Contains(anon.Evidence, "不自动推导匿名标签") {
			t.Fatalf("contradictory clear wording: %q", anon.Evidence)
		}
		// 高分只是单源欺诈证据，不应被改写成代理结论。
		if p.AnonLabel != "无" {
			t.Fatalf("fraud score changed anon label to %q", p.AnonLabel)
		}
	})

	t.Run("abuse_below_upgrade_threshold_keeps_label_and_explains_evidence", func(t *testing.T) {
		p := newProfile(83)
		abuse := detectIPAbuse(context.Background(), &SharedEnv{ipProfileData: p})
		if abuse.RawValue != "无" || abuse.Reason != "risk_clear" {
			t.Fatalf("unexpected abuse result: %+v", abuse)
		}
		if !strings.Contains(abuse.Evidence, "ippure(fraud=83)") || !strings.Contains(abuse.Evidence, "flagged=1") {
			t.Fatalf("missing original evidence: %q", abuse.Evidence)
		}
		if strings.Contains(abuse.Evidence, "风险源确认无命中") ||
			!strings.Contains(abuse.Evidence, "未满足当前滥用标签的升级条件") {
			t.Fatalf("contradictory clear wording: %q", abuse.Evidence)
		}
		if p.AbuseLabel != "无" {
			t.Fatalf("single-source score changed abuse label to %q", p.AbuseLabel)
		}
	})
}
