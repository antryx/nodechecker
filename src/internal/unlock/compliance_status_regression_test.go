package unlock

import (
	"context"
	"net/http"
	"testing"
)

func TestChatGPTComplianceRateLimitAndChallengeOverrideBlockMarkers(t *testing.T) {
	for _, tc := range []struct {
		name string
		code int
		body string
	}{
		{"rate limited", http.StatusTooManyRequests, `{"error":"unsupported_country"}`},
		{"challenge", http.StatusForbidden, `Just a moment... cf_chl unsupported_country`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env, close := localEnv(t, tc.code, tc.body)
			defer close()
			got := env.probeChatGPTRegion(context.Background())
			if got.locked || got.err == nil {
				t.Errorf("compliance: ambiguous response classified as locked: %+v", got)
			}
			web := env.probeChatGPTWeb(context.Background())
			if web.locked || !web.blocked {
				t.Errorf("web: ambiguous response classified as locked: %+v", web)
			}
			mobile := chatGPTMobileEvidence(tc.code, []byte(tc.body))
			if mobile == nil || mobile.Status != StatusError {
				t.Errorf("mobile: ambiguous response classified as locked: %+v", mobile)
			}
		})
	}
}
