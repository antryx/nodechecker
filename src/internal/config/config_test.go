package config

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestDefaultOutputPathAndExplicitOverride(t *testing.T) {
	if got := DefaultConfig().Output.CSVFile; got != "output/{source}_{time}.csv" {
		t.Fatalf("default path: %q", got)
	}
	for _, tc := range []struct{ name, content, want string }{
		{"missing", "output: {}\n", "output/{source}_{time}.csv"},
		{"blank", "output:\n  csv_file: ''\n", "output/{source}_{time}.csv"},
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

// TestBundledAndFallbackDefaultsMatch 读取仓库根目录随包发布的 config.yaml（唯一真源，
// 不在 src 下保留副本），并确认它与代码内的默认值一致。
func TestBundledAndFallbackDefaultsMatch(t *testing.T) {
	c, err := Load(filepath.Join("..", "..", "..", "config.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	d := DefaultConfig()
	if !reflect.DeepEqual(c.Unlock.Platforms, d.Unlock.Platforms) || c.Output.IncludeStatusColumn != d.Output.IncludeStatusColumn || !reflect.DeepEqual(c.SpeedTest.FallbackURLs, d.SpeedTest.FallbackURLs) || c.SpeedTest.DownloadURL != d.SpeedTest.DownloadURL || c.Latency.PingCount != d.Latency.PingCount {
		t.Fatalf("bundled and fallback defaults differ")
	}
}
