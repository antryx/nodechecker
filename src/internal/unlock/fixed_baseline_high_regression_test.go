package unlock

import (
	"context"
	"net/http"
	"testing"
	"time"
)

func TestFixedBaselineH05BootstrapRestrictedRegionCannotBeWashedByAPI401(t *testing.T) {
	for _, tc := range []struct {
		name      string
		traceBody string
	}{
		{name: "supported edge region", traceBody: "loc=US\n"},
		{name: "missing edge region", traceBody: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			routes := map[string]chatGPTRoute{
				"claude.ai/cdn-cgi/trace":     {code: http.StatusOK, body: tc.traceBody},
				"claude.ai/login":             {code: http.StatusForbidden, body: `Just a moment... cf_chl`, headers: map[string]string{"cf-mitigated": "challenge"}},
				"claude.ai/api/bootstrap":     {code: http.StatusOK, body: `{"statsig":{"user":{"country":"HK"}}}`},
				"api.anthropic.com/v1/models": {code: http.StatusUnauthorized, body: `{"type":"error","error":{"type":"authentication_error"}}`},
			}
			env, cleanup := newChatGPTRouteEnv(t, routes, nil, nil)
			defer cleanup()
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			defer cancel()
			got := detectClaude(ctx, env)
			if got.Status != StatusError || got.Reason != "region_conflict" || got.Region != "HK" || got.RegionSource != "claude_bootstrap" {
				t.Fatalf("restricted bootstrap evidence was washed white: %+v", got)
			}
		})
	}
}
