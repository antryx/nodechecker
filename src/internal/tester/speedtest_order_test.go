package tester

import (
	"slices"
	"testing"

	"github.com/antryx/nodechecker/internal/config"
)

// speedTestURLOrder：主源在前，回退源按配置顺序去重追加。
func TestSpeedTestURLOrder(t *testing.T) {
	cfg := config.SpeedTestConfig{
		DownloadURL:  "https://speed.cloudflare.com/__down?bytes=20971520",
		FallbackURLs: []string{"https://a.test/f1", "  ", "https://b.test/f2", "https://a.test/f1"},
	}

	got := speedTestURLOrder(cfg)
	want := []string{"https://speed.cloudflare.com/__down?bytes=20971520", "https://a.test/f1", "https://b.test/f2"}
	if !slices.Equal(got, want) {
		t.Fatalf("默认顺序应为主源+去重回退，got %v", got)
	}

	// 主源留空：仅回退源可用
	cfg.DownloadURL = ""
	got = speedTestURLOrder(cfg)
	want = []string{"https://a.test/f1", "https://b.test/f2"}
	if !slices.Equal(got, want) {
		t.Fatalf("空主源应回退到 fallback_urls，got %v", got)
	}
}
