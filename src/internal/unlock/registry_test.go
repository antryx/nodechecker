package unlock

import "testing"

func TestErrorCellIsNotLocked(t *testing.T) {
	if got := (Result{Status: StatusError}).FormatCellWithRegion(false); got != "-" {
		t.Fatalf("got %q", got)
	}
	if got := (Result{Status: StatusLocked}).FormatCellWithRegion(false); got != "×" {
		t.Fatalf("got %q", got)
	}
}

// ActivePlatformIDs：关闭时返回 nil，开启时原样返回用户列表（拼错/重复项由 -validate 提示、运行时跳过）。
func TestActivePlatformIDs(t *testing.T) {
	media := MediaPlatformIDs()
	if len(media) == 0 {
		t.Fatal("媒体平台注册表为空")
	}
	for _, id := range media {
		if def, ok := GetPlatform(id); !ok || def.Category == CategoryRisk {
			t.Fatalf("媒体平台列表不应包含 Risk 类或未注册的 ID: %q", id)
		}
	}
	for _, id := range []string{"ip_native", "ip_usage", "ip_subnet", "ip_anon", "ip_abuse", "ip_coverage"} {
		if def, ok := GetPlatform(id); !ok || def.Category != CategoryRisk {
			t.Fatalf("内置 IP 归属项 %q 应为 Risk 类", id)
		}
	}

	if got := ActivePlatformIDs(false, []string{"netflix"}); got != nil {
		t.Fatalf("解锁关闭时应返回 nil，got %#v", got)
	}

	platforms := []string{"netflix", "netflix", "bogus"}
	if got := ActivePlatformIDs(true, platforms); len(got) != 3 || got[0] != "netflix" || got[2] != "bogus" {
		t.Fatalf("开启时应原样返回 platforms，got %#v", got)
	}
}

func TestRetainedPlatformCatalog(t *testing.T) {
	want := map[string]bool{
		"ip_native": true, "ip_usage": true, "ip_subnet": true,
		"ip_anon": true, "ip_abuse": true, "ip_coverage": true,
		"ip_pure_score": true, "ip_scam_score": true, "ip_asn": true,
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
