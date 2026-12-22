package unlock

import (
	"context"
	"strings"
	"testing"
)

func TestRiskCoverageDiagnostic(t *testing.T) {
	for _, tc := range []struct {
		name string
		prof IPProfile
		want string
	}{
		{"ipv4_empty", IPProfile{IP: "203.0.113.50", FraudScore: -1}, "coverage=0/5"},
		{"ipv4_partial", IPProfile{IP: "203.0.113.50", FraudScore: 12, HasScamalytics: true, ScamalyticsScore: 20}, "coverage=2/5"},
		{"ipv6_empty", IPProfile{IP: "2001:db8::1", FraudScore: -1}, "coverage=0/3"},
		{"ipv6_partial", IPProfile{IP: "2001:db8::1", FraudScore: -1, HasScamalytics: true, ScamalyticsScore: 20, HasIPAPIRisk: true}, "coverage=2/3"},
		{"ipv6_ippure", IPProfile{IP: "2001:db8::1", FraudScore: 12, HasScamalytics: true, ScamalyticsScore: 20}, "coverage=2/4"},
		{"unknown_ip", IPProfile{FraudScore: -1}, ""},
		{"conflict", IPProfile{IP: "203.0.113.50", SourceConflict: true, FraudScore: -1}, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := riskEvidence(&tc.prof)
			if tc.want == "" {
				if strings.Contains(got, "coverage=") {
					t.Fatalf("unexpected coverage: %q", got)
				}
				return
			}
			if !strings.Contains(got, tc.want) || strings.Count(got, "coverage=") != 1 {
				t.Fatalf("evidence=%q, want one %q", got, tc.want)
			}
			if again := appendRiskCoverageEvidence(got, &tc.prof); again != got {
				t.Fatalf("coverage duplicated: %q", again)
			}
		})
	}
	if got := appendRiskCoverageEvidence("source conflict", nil); got != "source conflict" {
		t.Fatalf("nil profile changed evidence: %q", got)
	}
}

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
