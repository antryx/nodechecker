package validate

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/antryx/nodechecker/internal/config"
)

func TestBatch1AuditFixes(t *testing.T) {
	t.Run("BUG01_normalize_trims_probe_urls", func(t *testing.T) {
		path := writeTemp(t, `
inputs:
  manual_nodes: ["vless://uuid@example.com:443?security=tls&sni=example.com#N1"]
latency:
  probe_url: "  https://cp.cloudflare.com/generate_204  "
  fallback_probe_url: "  https://www.gstatic.com/generate_204  "
`)
		cfg, err := config.Load(path)
		if err != nil {
			t.Fatalf("config.Load: %v", err)
		}
		if cfg.Latency.ProbeURL != "https://cp.cloudflare.com/generate_204" {
			t.Fatalf("ProbeURL not trimmed: %q", cfg.Latency.ProbeURL)
		}
		if cfg.Latency.FallbackProbeURL != "https://www.gstatic.com/generate_204" {
			t.Fatalf("FallbackProbeURL not trimmed: %q", cfg.Latency.FallbackProbeURL)
		}
	})

	t.Run("BUG05_node_timeout_overflow_rejected", func(t *testing.T) {
		path := writeTemp(t, fmt.Sprintf(`
inputs:
  manual_nodes: ["vless://uuid@example.com:443?security=tls&sni=example.com#N1"]
network:
  node_timeout_sec: %d
`, config.MaxNodeTimeoutSec+1))
		res := validateConfigFile(path)
		is := findIssue(res.Issues, "network.node_timeout_sec")
		if is == nil || is.Level != LevelError {
			t.Fatalf("expected LevelError for overflowing node_timeout_sec, got %+v", is)
		}
	})

	t.Run("BUG09_subscription_timeout_overflow_rejected", func(t *testing.T) {
		path := writeTemp(t, fmt.Sprintf(`
inputs:
  subscriptions: ["https://example.com/sub"]
  sub_timeout_sec: %d
`, config.MaxNodeTimeoutSec+1))
		res := validateConfigFile(path)
		is := findIssue(res.Issues, "inputs.sub_timeout_sec")
		if is == nil || is.Level != LevelError {
			t.Fatalf("expected LevelError for overflowing sub_timeout_sec, got %+v", is)
		}
	})

	t.Run("BUG11_output_dir_is_regular_file", func(t *testing.T) {
		dir := t.TempDir()
		blocker := filepath.Join(dir, "output")
		if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		cfg := config.DefaultConfig()
		cfg.Inputs.ManualNodes = []string{"vless://uuid@example.com:443?security=tls&sni=example.com#N1"}
		cfg.Output.CSVFile = filepath.Join(blocker, "result.csv")
		res := &Result{}
		checkOutput(res, cfg)
		is := findIssue(res.Issues, "output.csv_file")
		if is == nil || is.Level != LevelError {
			t.Fatalf("expected LevelError when output parent is a file, got %+v", is)
		}
	})

	t.Run("CON02_sole_ftp_and_oversized_file_error", func(t *testing.T) {
		path := writeTemp(t, `
inputs:
  subscriptions: ["ftp://example.com/sub"]
`)
		res := validateConfigFile(path)
		var found *Issue
		for i := range res.Issues {
			if res.Issues[i].Field == "inputs" {
				found = &res.Issues[i]
				break
			}
		}
		if found == nil || found.Level != LevelError {
			t.Fatalf("expected exact Field==inputs LevelError for sole ftp source, got issues=%+v", res.Issues)
		}
	})

	t.Run("CON13_empty_download_url_with_valid_fallback_ok", func(t *testing.T) {
		cfg := config.DefaultConfig()
		cfg.SpeedTest.Enabled = true
		cfg.SpeedTest.DownloadURL = ""
		cfg.SpeedTest.FallbackURLs = []string{"https://speed.cloudflare.com/__down?bytes=1000000"}
		res := &Result{}
		checkSpeed(res, cfg)
		if is := findIssue(res.Issues, "speedtest.download_url"); is != nil {
			t.Fatalf("unexpected download_url issue when fallback_urls has valid URL: %+v", is)
		}
	})

	t.Run("CON14_colon_logs_dir_non_windows_warns", func(t *testing.T) {
		if runtime.GOOS == "windows" {
			t.Skip("non-Windows behavior test")
		}
		cfg := config.DefaultConfig()
		cfg.Advanced.Logs.Enabled = true
		cfg.Advanced.Logs.Dir = "logs/run:01"
		res := &Result{}
		checkAdvanced(res, cfg)
		is := findIssue(res.Issues, "advanced.logs.dir")
		if is == nil || is.Level != LevelWarn {
			t.Fatalf("expected LevelWarn on non-Windows for colon dir, got %+v", is)
		}
	})

	t.Run("CON15_flow_map_manual_node_no_warn", func(t *testing.T) {
		cfg := config.DefaultConfig()
		cfg.Inputs.ManualNodes = []string{`{name: N1, type: ss, server: example.com, port: 443}`}
		res := &Result{}
		checkInputs(res, cfg)
		if is := findIssue(res.Issues, "inputs.manual_nodes[0]"); is != nil {
			t.Fatalf("unexpected warning for flow map manual node: %+v", is)
		}
	})

	t.Run("CON16_disabled_latency_and_speed_suppress_tuning_warns", func(t *testing.T) {
		cfg := config.DefaultConfig()
		cfg.Latency.Enabled = false
		cfg.Latency.PingCount = 2
		cfg.SpeedTest.Enabled = false
		cfg.Network.SpeedConcurrent = 16
		res := &Result{}
		checkNetwork(res, cfg)
		checkLatency(res, cfg)
		if is := findIssue(res.Issues, "latency.ping_count"); is != nil {
			t.Fatalf("unexpected latency.ping_count warning when latency disabled: %+v", is)
		}
		if is := findIssue(res.Issues, "network.speed_concurrent"); is != nil {
			t.Fatalf("unexpected speed_concurrent warning when speedtest disabled: %+v", is)
		}
	})

	t.Run("CON17_tab_in_comment_no_warn", func(t *testing.T) {
		path := writeTemp(t, "# comment\twith\ttab\ninputs:\n  manual_nodes: [\"vless://uuid@example.com:443?security=tls&sni=example.com#N1\"]\n")
		res := validateConfigFile(path)
		for _, is := range res.Issues {
			if strings.Contains(is.Problem, "Tab") {
				t.Fatalf("unexpected Tab warning for comment tab: %+v", is)
			}
		}
	})
}
