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
				t.Fatalf("ambiguous response must not be classified as locked: %+v", got)
			}
		})
	}
}
