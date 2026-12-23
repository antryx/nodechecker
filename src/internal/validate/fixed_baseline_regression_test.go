package validate

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"testing"

	"github.com/antryx/nodechecker/internal/config"
)

func TestFixedBaselineUnsafeRuntimeBoundsAreErrors(t *testing.T) {
	maxInt := int(^uint(0) >> 1)
	cases := []struct {
		name  string
		yaml  string
		field string
	}{
		{name: "timeout overflow", yaml: fmt.Sprintf("latency:\n  timeout_ms: %d\n", maxInt), field: "latency.timeout_ms"},
		{name: "ping allocation", yaml: fmt.Sprintf("latency:\n  ping_count: %d\n", maxInt), field: "latency.ping_count"},
		{name: "speed limit infinity", yaml: fmt.Sprintf("speedtest:\n  total_speed_limit_mib_s: %g\n", math.MaxFloat64), field: "speedtest.total_speed_limit_mib_s"},
		{name: "download bytes", yaml: fmt.Sprintf("speedtest:\n  download_mb: %d\n", maxInt), field: "speedtest.download_mb"},
		{name: "speed duration", yaml: fmt.Sprintf("speedtest:\n  timeout_sec: %d\n", maxInt), field: "speedtest.timeout_sec"},
		{name: "stream allocation", yaml: fmt.Sprintf("speedtest:\n  streams: %d\n", maxInt), field: "speedtest.streams"},
		{name: "latency bound", yaml: fmt.Sprintf("latency:\n  timeout_ms: %d\n", config.MaxLatencyTimeoutMS+1), field: "latency.timeout_ms"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.yaml")
			if err := os.WriteFile(path, []byte(tc.yaml), 0o600); err != nil {
				t.Fatal(err)
			}
			res := validateConfigFile(path)
			if res.OK() {
				t.Fatalf("unsafe config passed validation: %+v", res.Issues)
			}
			for _, issue := range res.Issues {
				if issue.Field == tc.field && issue.Level == LevelError {
					return
				}
			}
			t.Fatalf("missing error for %s: %+v", tc.field, res.Issues)
		})
	}
}
