package unlock

import (
	"net/http"
	"testing"
)

func TestDisneyRegisterChallengeOverridesStructuredLocationError(t *testing.T) {
	v := disneySessionView{ErrKind: "loc_forbidden", HasErrors: true}
	got := classifyDisneyAPIFromHTTP(disneyHTTP{status: http.StatusForbidden, code: "challenge"}, v, true, false, "builtin")
	if got.code != "challenge" {
		t.Fatalf("challenge must override location error: %+v", got)
	}
}
