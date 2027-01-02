package unlock

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/antryx/nodechecker/internal/config"
)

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

// 公开目录只剩 5 个 IP 情报检测器：AI 解锁（ChatGPT / Claude）与媒体列已删除，
// 任何回潮都会让这里先红。
func TestRetainedPlatformCatalog(t *testing.T) {
	want := []string{"ip_native", "ip_usage", "ip_subnet", "ip_anon", "ip_abuse"}
	if got := AllPlatformIDs(); len(got) != len(want) {
		t.Fatalf("registry has %d platforms %v, want %v", len(got), got, want)
	}
	for _, id := range want {
		def, ok := GetPlatform(id)
		if !ok {
			t.Fatalf("missing retained platform %q", id)
		}
		if def.Category != CategoryRisk {
			t.Errorf("%s category = %v, want risk", id, def.Category)
		}
		if def.ColumnName == "" || def.Detect == nil {
			t.Errorf("%s definition incomplete: %+v", id, def)
		}
	}
	active := ActivePlatformIDs(true, want)
	if len(active) != len(want) {
		t.Fatalf("active = %v, want %v", active, want)
	}
	if got := ActivePlatformIDs(false, want); got != nil {
		t.Fatalf("disabled unlock must activate nothing, got %v", got)
	}
}

// 取消后不得发出探测请求，也不得产出任何标签：一律跳过。
func TestCanceledPlatformIsSkipped(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	results := RunAllTraced(ctx, &SharedEnv{}, []string{"ip_native"}, 1, 1, 0, nil)
	got, ok := results["ip_native"]
	if !ok || (got.Outcome() != "skipped" && !errors.Is(got.Err, context.Canceled)) {
		t.Fatalf("unexpected canceled result: %+v", results)
	}
	if cell := got.FormatCell(); cell != "-" {
		t.Fatalf("canceled cell = %q, want -", cell)
	}
}

// 单元格只有两种结局：有原始值就照抄，没有一律写 "-"（没测 ≠ 有风险）。
func TestFormatCellOnlyEmitsRawValueOrDash(t *testing.T) {
	cases := []struct {
		res  Result
		want string
	}{
		{Result{}, "-"},
		{Result{Status: StatusError}, "-"},
		{Result{Status: StatusSkipped}, "-"},
		{Result{Status: StatusError, Err: errIPIntelUnavailable}, "-"},
		{Result{RawValue: "原生"}, "原生"},
		{Result{RawValue: "12%"}, "12%"},
	}
	for _, tc := range cases {
		if got := tc.res.FormatCell(); got != tc.want {
			t.Errorf("FormatCell(%+v) = %q, want %q", tc.res, got, tc.want)
		}
	}
}
