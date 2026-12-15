package unlock

import (
	"context"
	"net/http"
	"strings"
	"testing"
)

func TestDisneyRegisterChallengeOverridesStructuredLocationError(t *testing.T) {
	v := disneySessionView{ErrKind: "loc_forbidden", HasErrors: true}
	got := classifyDisneyAPIFromHTTP(disneyHTTP{status: http.StatusForbidden, code: "challenge"}, v, true, false, "builtin")
	if got.code != "challenge" {
		t.Fatalf("challenge must override location error: %+v", got)
	}
}

func TestDisneySuccessfulJSONWithChallengeTextIsNotChallenge(t *testing.T) {
	h := newDisneyHarness(t)
	h.regFix = disneyStepOK(strings.TrimSuffix(disneyRegJSON(true, "IT"), "}") + `,"metadata":"cf_chl"}`)
	got := h.run(context.Background())
	if got.Status != StatusUnlocked || got.Region != "IT" {
		t.Fatalf("valid session JSON must not be treated as a challenge: %+v", got)
	}
}
