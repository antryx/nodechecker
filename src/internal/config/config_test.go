package config

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestDefaultOutputPathAndExplicitOverride(t *testing.T) {
	if got := DefaultConfig().Output.CSVFile; got != "output/result.csv" {
		t.Fatalf("default path: %q", got)
	}
	for _, tc := range []struct{ name, content, want string }{
		{"missing", "output: {}\n", "output/result.csv"},
		{"blank", "output:\n  csv_file: ''\n", "output/result.csv"},
		{"custom", "output:\n  csv_file: 'other/report.csv'\n", "other/report.csv"},
		{"old", "output:\n  csv_file: 'result.csv'\n", "result.csv"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := filepath.Join(t.TempDir(), "config.yaml")
			if err := os.WriteFile(p, []byte(tc.content), 0600); err != nil {
				t.Fatal(err)
			}
			cfg, err := Load(p)
			if err != nil {
				t.Fatal(err)
			}
			if cfg.Output.CSVFile != tc.want {
				t.Fatalf("got %q want %q", cfg.Output.CSVFile, tc.want)
			}
		})
	}
}

func TestBundledAndFallbackDefaultsMatch(t *testing.T) {
	c, err := Load(filepath.Join("..", "..", "config.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	d := DefaultConfig()
	if !reflect.DeepEqual(c.Unlock.Platforms, d.Unlock.Platforms) || c.Output.IncludeStatusColumn != d.Output.IncludeStatusColumn || !reflect.DeepEqual(c.SpeedTest.FallbackURLs, d.SpeedTest.FallbackURLs) || c.SpeedTest.DownloadURL != d.SpeedTest.DownloadURL || c.Latency.PingCount != d.Latency.PingCount {
		t.Fatalf("bundled and fallback defaults differ")
	}
}

func TestNewDefaultsAreConservative(t *testing.T) {
	cfg := DefaultConfig()
	if cfg.Inputs.SkipPlaceholderNodes {
		t.Error("skip_placeholder_nodes 默认应为 false（避免误判真实节点名）")
	}
	if cfg.Unlock.AllowInsecureGeoIP {
		t.Error("allow_insecure_geoip 默认应为 false（默认只用 HTTPS 源）")
	}
	if !cfg.Output.IncludeSpeedNoteColumn {
		t.Error("include_speed_note_column 默认应为 true")
	}
	if want := "clash.meta/" + CoreVersion; cfg.Inputs.SubUserAgent != want {
		t.Errorf("sub_user_agent = %q want %q", cfg.Inputs.SubUserAgent, want)
	}
}

func TestNewOptionsParsedFromYAML(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config.yaml")
	content := "inputs:\n  skip_placeholder_nodes: true\nunlock:\n  allow_insecure_geoip: true\noutput:\n  include_speed_note_column: false\n"
	if err := os.WriteFile(p, []byte(content), 0600); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(p)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Inputs.SkipPlaceholderNodes || !cfg.Unlock.AllowInsecureGeoIP || cfg.Output.IncludeSpeedNoteColumn {
		t.Fatalf("新配置项未生效: %+v / %+v / %+v", cfg.Inputs.SkipPlaceholderNodes, cfg.Unlock.AllowInsecureGeoIP, cfg.Output.IncludeSpeedNoteColumn)
	}
}
