package validate

import (
	"strings"
	"testing"

	"github.com/antryx/nodechecker/internal/config"
)

func TestRemovedIPScoreValidation(t *testing.T) {
	for _, tc := range []struct {
		name, yaml string
		count      int
		errors     int
	}{
		{"default", "unlock: {}\n", 10, 0},
		{"explicit scores", "unlock:\n  platforms: [ip_native, ip_pure_score, ip_scam_score, ip_asn]\n", 2, 2},
		{"old aliases", "unlock:\n  platforms: [pure_score, ippure_score, scam_score, scamalytics_score]\n", 0, 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := config.LoadBytes([]byte(tc.yaml))
			if err != nil {
				t.Fatal(err)
			}
			if got := activePlatformCount(cfg); got != tc.count {
				t.Fatalf("active count=%d, want %d", got, tc.count)
			}
			res := &Result{}
			checkUnlock(res, cfg)
			errors := 0
			for _, issue := range res.Issues {
				if issue.Level == LevelError && strings.Contains(issue.Problem, "未知平台 ID") {
					errors++
				}
				if issue.Level == LevelWarn && strings.Contains(issue.Problem, "原始评分列") {
					t.Fatalf("removed scores should not receive a dedicated warning: %+v", issue)
				}
			}
			if errors != tc.errors {
				t.Fatalf("unknown score errors=%d, want %d: %v", errors, tc.errors, res.Issues)
			}
		})
	}
	for _, typo := range []string{"ip_pure_scor", "ip_scam_scor"} {
		if got := suggestPlatform(typo); strings.Contains(got, "ip_pure_score") || strings.Contains(got, "ip_scam_score") {
			t.Fatalf("removed score leaked into suggestions: %s", got)
		}
	}
}

func TestHiddenIPCoverageNotSuggested(t *testing.T) {
	if got := suggestPlatform("ip_coverag"); strings.Contains(got, "ip_coverage") {
		t.Fatalf("hidden ID leaked into suggestions: %s", got)
	}
}

func TestActivePlatformCountDeduplicatesCanonicalIDs(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Unlock.Enabled = true
	cfg.Unlock.Platforms = []string{"chatgpt", " ChatGPT_web ", "chatgpt_web", "netflix", "NETFLIX"}
	if got := activePlatformCount(cfg); got != 2 {
		t.Fatalf("actual distinct detectors = %d, want 2", got)
	}
	res := &Result{}
	checkUnlock(res, cfg)
	if is := findIssue(res.Issues, `unlock.platforms["0"]`); is == nil || is.Level != LevelError || !strings.Contains(is.Suggestion, "chatgpt_web") {
		t.Fatalf("old alias should be invalid with canonical suggestion: %+v", res.Issues)
	}
}

func TestIPCoverageExplicitPlatformAffectsValidationCount(t *testing.T) {
	for _, tc := range []struct {
		name, yaml    string
		count         int
		hidden, empty bool
	}{
		{"default", "unlock: {}\n", 10, false, false},
		{"unknown switch alone", "unlock:\n  show_ip_coverage: true\n", 10, false, false},
		{"unknown false does not suppress list", "unlock:\n  show_ip_coverage: false\n  platforms: [ip_native, ip_coverage]\n", 2, true, false},
		{"explicit list", "unlock:\n  platforms: [ip_native, ip_coverage]\n", 2, true, false},
		{"old aliases ignored", "unlock:\n  platforms: [ip_native, ip_cov, coverage, ip_coverage]\n", 2, true, false},
		{"unknown switch cannot satisfy empty list", "unlock:\n  show_ip_coverage: true\n  platforms: []\n", 0, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := config.LoadBytes([]byte(tc.yaml))
			if err != nil {
				t.Fatal(err)
			}
			if got := activePlatformCount(cfg); got != tc.count {
				t.Fatalf("active count=%d, want %d", got, tc.count)
			}
			res := &Result{}
			checkUnlock(res, cfg)
			var emptyIssue *Issue
			for _, issue := range res.Issues {
				if issue.Field == "unlock.platforms" && issue.Level == LevelError && strings.Contains(issue.Problem, "未列出任何平台 ID") {
					emptyIssue = &issue
					break
				}
			}
			if (emptyIssue != nil) != tc.empty {
				t.Fatalf("empty platform validation=%v, want %v: %v", emptyIssue, tc.empty, res.Issues)
			}
			hidden := 0
			for _, issue := range res.Issues {
				if issue.Level != LevelWarn {
					continue
				}
				if issue.Field == "unlock.show_ip_coverage" {
					t.Fatalf("unknown key must not receive a dedicated warning: %+v", issue)
				}
				if strings.HasPrefix(issue.Field, "unlock.platforms[") && strings.Contains(issue.Problem, "核验覆盖") {
					hidden++
					wantField := `unlock.platforms["1"]`
					if tc.name == "old aliases ignored" {
						wantField = `unlock.platforms["3"]`
					}
					if issue.Field != wantField {
						t.Fatalf("hidden coverage warning must point to the explicit canonical ID %s: %+v", wantField, issue)
					}
				}
			}
			if (hidden == 1) != tc.hidden || hidden > 1 {
				t.Fatalf("hidden warnings=%d, want %v: %v", hidden, tc.hidden, res.Issues)
			}
			if tc.name == "old aliases ignored" {
				for _, field := range []string{`unlock.platforms["1"]`, `unlock.platforms["2"]`} {
					if is := findIssue(res.Issues, field); is == nil || is.Level != LevelError || !strings.Contains(is.Problem, "未知平台 ID") {
						t.Fatalf("old alias should be a platform error: %+v", res.Issues)
					}
				}
			}
		})
	}
}
