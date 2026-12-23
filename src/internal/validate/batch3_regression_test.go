package validate

import (
	"fmt"
	"testing"

	"github.com/antryx/nodechecker/internal/config"
)

func TestB3ValidateSpeedHardBounds(t *testing.T) {
	path := writeTemp(t, fmt.Sprintf(`
inputs:
  manual_nodes: ["vless://uuid@example.com:443?security=tls&sni=example.com#N1"]
speedtest:
  download_mb: %d
  timeout_sec: %d
  streams: %d
`, config.MaxSpeedDownloadMB+1, config.MaxSpeedTimeoutSec+1, config.MaxSpeedStreams+1))

	res := validateConfigFile(path)
	for _, field := range []string{"speedtest.download_mb", "speedtest.timeout_sec", "speedtest.streams"} {
		is := findIssue(res.Issues, field)
		if is == nil || is.Level != LevelError {
			t.Fatalf("expected LevelError for %s, got %+v", field, is)
		}
	}
}
