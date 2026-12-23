package validate

import (
	"fmt"
	"testing"

	"github.com/antryx/nodechecker/internal/config"
)

func TestUnlockDurationAndRetryBoundsAreRejected(t *testing.T) {
	for _, tc := range []struct {
		name  string
		yaml  string
		field string
	}{
		{
			name:  "timeout_seconds_overflow",
			yaml:  fmt.Sprintf("unlock:\n  enabled: true\n  timeout_sec: %d\n", config.MaxNodeTimeoutSec+1),
			field: "unlock.timeout_sec",
		},
		{
			name:  "retry_backoff_overflow",
			yaml:  fmt.Sprintf("unlock:\n  enabled: true\n  retries: %d\n", config.MaxUnlockRetries+1),
			field: "unlock.retries",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := validateConfigFile(writeTemp(t, tc.yaml))
			issue := findIssue(res.Issues, tc.field)
			if issue == nil || issue.Level != LevelError {
				t.Fatalf("expected LevelError for %s, got %+v (all issues: %+v)", tc.field, issue, res.Issues)
			}
		})
	}
}
