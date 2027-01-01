package unlock

import (
	"context"
	"strings"
	"testing"

	"github.com/antryx/nodechecker/internal/config"
)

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
	for _, id := range []string{"ip_native", "ip_usage", "ip_subnet", "ip_anon", "ip_abuse"} {
		if def, ok := GetPlatform(id); !ok || def.Category != CategoryRisk {
			t.Fatalf("内置 IP 归属项 %q 应为 Risk 类", id)
		}
	}

	if got := ActivePlatformIDs(false, []string{"claude"}); got != nil {
		t.Fatalf("解锁关闭时应返回 nil，got %#v", got)
	}

	platforms := []string{"claude", "claude", "bogus"}
	if got := ActivePlatformIDs(true, platforms); len(got) != 3 || got[0] != "claude" || got[2] != "bogus" {
		t.Fatalf("开启时应原样返回 platforms，got %#v", got)
	}
}

func TestDefaultIPRiskCoverageOnlyInDiagnostics(t *testing.T) {
	cfg := config.DefaultConfig()
	var riskIDs []string
	for _, id := range cfg.Unlock.Platforms {
		if strings.HasPrefix(id, "ip_") {
			riskIDs = append(riskIDs, id)
		}
	}
	if len(riskIDs) != 5 {
		t.Fatalf("default risk IDs: %v", riskIDs)
	}
	env := &SharedEnv{ipProfileData: &IPProfile{IP: "203.0.113.50", Attribution: AttrNative, FraudScore: -1}}
	results := RunAllTraced(context.Background(), env, riskIDs, 2, 1, 0, nil)
	for _, id := range []string{"ip_anon", "ip_abuse"} {
		if got := results[id].Evidence; !strings.Contains(got, "coverage=0/5") {
			t.Fatalf("%s diagnostic evidence: %q", id, got)
		}
	}
	if got := results["ip_native"].Evidence; strings.Contains(got, "coverage=") {
		t.Fatalf("coverage should not be duplicated on every default risk item: %q", got)
	}
}

func TestRemovedScoreColumnsDoNotAffectRiskEvidence(t *testing.T) {
	p := &IPProfile{
		IP: "203.0.113.55", LandingCountry: "US", WHOISCountry: "US", HasIPPure: true,
		HasIPAPI: true, HasWHOIS: true, RawHosting: true, FraudScore: 80,
		HasScamalytics: true, ScamalyticsScore: 55,
	}
	EvaluateCleanIPModel(p)
	base := RunAllTraced(context.Background(), &SharedEnv{ipProfileData: p}, []string{"ip_abuse"}, 2, 1, 0, nil)
	withScores := RunAllTraced(context.Background(), &SharedEnv{ipProfileData: p}, []string{"ip_abuse", "ip_pure_score", "ip_scam_score"}, 2, 1, 0, nil)
	if base["ip_abuse"].RawValue != "高危滥用" || base["ip_abuse"].RawValue != withScores["ip_abuse"].RawValue || base["ip_abuse"].Evidence != withScores["ip_abuse"].Evidence {
		t.Fatalf("removed columns changed risk result: base=%+v with=%+v", base["ip_abuse"], withScores["ip_abuse"])
	}
	if len(withScores) != 1 {
		t.Fatalf("removed scores should not return detectors: %+v", withScores)
	}
	for _, source := range []string{"ippure(fraud=80)", "scamalytics(fraud=55)"} {
		if !strings.Contains(base["ip_abuse"].Evidence, source) {
			t.Fatalf("risk diagnostics lost %q: %q", source, base["ip_abuse"].Evidence)
		}
	}
}

func TestRetainedPlatformCatalog(t *testing.T) {
	want := map[string]bool{
		"ip_native": true, "ip_usage": true, "ip_subnet": true,
		"ip_anon": true, "ip_abuse": true,
		"chatgpt_web": true, "claude": true,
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
	for _, id := range []string{
		"openai", "chatgpt", "disney+", "disneyplus", "ip_type", "iptype", "ip_class", "native", "broadcast", "attribution", "isp",
		"usage", "subnet", "ip_subnet_feature", "anon", "anonymity", "abuse", "risk_abuse", "coverage", "ip_cov",
		"ippure_score", "pure_score", "scam_score", "scamalytics_score", "asn", "ip_org", "ip_pure_score", "ip_scam_score",
		"ip_coverage", "ip_asn",
	} {
		if def, ok := GetPlatform(id); ok {
			t.Errorf("removed platform or alias %q is still registered: %+v", id, def)
		}
	}
	defs := AllPlatformDefs()
	if len(defs) != len(ids) {
		t.Fatalf("public definitions=%d, IDs=%d", len(defs), len(ids))
	}
	if len(MediaPlatformIDs()) != 2 {
		t.Fatal("expected 2 media/AI detectors")
	}
	for _, id := range []string{"chatgpt_android", "chatgpt_ios", "copilot", "meta_ai", "steam", "youtube", "youtube_cdn", "tiktok", "bilibili_hkmctw", "bilibili_tw", "google_play", "hulu", "prime_video", "kktv", "dmm"} {
		if _, ok := GetPlatform(id); ok {
			t.Errorf("removed detector %q is still registered", id)
		}
	}
}
