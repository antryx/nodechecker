package tester

import (
	"slices"
	"testing"

	"github.com/antryx/nodechecker/internal/config"
)

// speedTestURLOrder：默认顺序 = 主源 + 回退源（去重）；random 时保持集合不变、顺序打乱
func TestSpeedTestURLOrder(t *testing.T) {
	cfg := config.SpeedTestConfig{
		DownloadURL:  "https://speed.cloudflare.com/__down?bytes=20971520",
		FallbackURLs: []string{"https://a.test/f1", "  ", "https://b.test/f2", "https://a.test/f1"},
	}

	got := speedTestURLOrder(cfg, nil)
	want := []string{"https://speed.cloudflare.com/__down?bytes=20971520", "https://a.test/f1", "https://b.test/f2"}
	if !slices.Equal(got, want) {
		t.Fatalf("默认顺序应为主源+去重回退，got %v", got)
	}

	// random 模式：receiver 为原集合的一个排列
	cfg.RandomSpeedURL = true
	shuffle := func(n int, swap func(i, j int)) {
		// 固定打乱：把第一个元素挪到末尾，便于断言
		for i := 0; i < n-1; i++ {
			swap(i, i+1)
		}
	}
	got = speedTestURLOrder(cfg, shuffle)
	if len(got) != len(want) {
		t.Fatalf("打乱后长度应不变，got %v", got)
	}
	for _, u := range want {
		if !slices.Contains(got, u) {
			t.Fatalf("打乱后应保留全部源，missing %q in %v", u, got)
		}
	}
	if slices.Equal(got, want) {
		t.Fatalf("给定打乱函数后顺序应改变，got %v", got)
	}

	// 主源留空：仅回退源可用
	cfg.DownloadURL = ""
	cfg.RandomSpeedURL = false
	got = speedTestURLOrder(cfg, nil)
	want = []string{"https://a.test/f1", "https://b.test/f2"}
	if !slices.Equal(got, want) {
		t.Fatalf("空主源应回退到 fallback_urls，got %v", got)
	}

	// shuffle 为 nil 时即使开 random 也不应 panic
	cfg.RandomSpeedURL = true
	got = speedTestURLOrder(cfg, nil)
	if !slices.Equal(got, want) {
		t.Fatalf("shuffle 为 nil 应保持默认顺序，got %v", got)
	}
}
