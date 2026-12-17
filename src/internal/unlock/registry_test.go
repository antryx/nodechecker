package unlock

import "testing"

func TestErrorCellIsNotLocked(t *testing.T) {
	if got := (Result{Status: StatusError}).FormatCell("√", "×"); got != "-" {
		t.Fatalf("got %q", got)
	}
	if got := (Result{Status: StatusLocked}).FormatCell("√", "×"); got != "×" {
		t.Fatalf("got %q", got)
	}
}

// 全开只包含媒体/AI 项，Risk 类必须显式列出；显式列出的项追加在后且不重复——与 -validate 摘要和运行时共用同一口径。
func TestActivePlatformIDsAllModeExcludesImplicitRisk(t *testing.T) {
	media := MediaPlatformIDs()
	if len(media) == 0 {
		t.Fatal("媒体平台注册表为空")
	}
	for _, id := range media {
		if def, ok := GetPlatform(id); !ok || def.Category == CategoryRisk {
			t.Fatalf("媒体平台列表不应包含 Risk 类或未注册的 ID: %q", id)
		}
	}
	for _, id := range []string{"ip_native", "ip_usage", "ip_badges"} {
		if def, ok := GetPlatform(id); !ok || def.Category != CategoryRisk {
			t.Fatalf("内置 IP 归属项 %q 应为 Risk 类", id)
		}
	}

	if got := ActivePlatformIDs(false, true, []string{"netflix"}); got != nil {
		t.Fatalf("解锁关闭时应返回 nil，got %#v", got)
	}

	// 未全开：原样返回用户列表，不替用户去重或过滤（拼错项由 -validate 提示、运行时跳过）。
	platforms := []string{"netflix", "netflix", "bogus"}
	if got := ActivePlatformIDs(true, false, platforms); len(got) != 3 || got[0] != "netflix" || got[2] != "bogus" {
		t.Fatalf("未全开时应原样返回 platforms，got %#v", got)
	}

	// 全开：媒体/AI 项 + 显式列出的 Risk 项；已在媒体列表中的 netflix（含大小写与别名）不重复。
	got := ActivePlatformIDs(true, true, []string{"ip_native", "Netflix", "chatgpt", "ip_badges", "ip_native"})
	if len(got) != len(media)+2 {
		t.Fatalf("全开时应为 %d 个媒体项 + 2 个显式 Risk 项，got %d: %#v", len(media), len(got), got)
	}
	if got[len(got)-2] != "ip_native" || got[len(got)-1] != "ip_badges" {
		t.Fatalf("显式列出的项应按原顺序追加在全开项之后，got %#v", got[len(got)-2:])
	}
	seen := map[string]int{}
	for _, id := range got {
		seen[id]++
	}
	for id, n := range seen {
		if n != 1 {
			t.Fatalf("全开结果中 %q 出现 %d 次，应为 1 次", id, n)
		}
	}
}

func TestRetainedPlatformCatalog(t *testing.T) {
	want := map[string]bool{
		"ip_native": true, "ip_usage": true, "ip_subnet": true,
		"ip_anon": true, "ip_abuse": true, "ip_coverage": true,
		"ip_pure_score": true, "ip_scam_score": true, "ip_asn": true,
		"ip_badges":   true,
		"chatgpt_web": true,
		"gemini":      true, "claude": true,
		"netflix": true, "disney": true,
	}
	ids := AllPlatformIDs()
	if len(ids) != len(want) {
		t.Fatalf("catalog has %d platforms, want %d: %v", len(ids), len(want), ids)
	}
	for _, id := range ids {
		if !want[id] {
			t.Errorf("unexpected platform %q", id)
		}
		delete(want, id)
	}
	if len(want) != 0 {
		t.Fatalf("missing platforms: %v", want)
	}
	if len(MediaPlatformIDs()) != 5 {
		t.Fatal("expected 5 media/AI detectors")
	}
	for _, id := range []string{"chatgpt_android", "chatgpt_ios", "copilot", "meta_ai", "steam", "youtube", "youtube_cdn", "tiktok", "bilibili_hkmctw", "bilibili_tw", "google_play", "hulu", "prime_video", "kktv", "dmm"} {
		if _, ok := GetPlatform(id); ok {
			t.Errorf("removed detector %q is still registered", id)
		}
	}
}
