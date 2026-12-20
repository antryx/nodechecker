package exporter

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/antryx/nodechecker/internal/config"
	"github.com/antryx/nodechecker/internal/parser"
	"github.com/antryx/nodechecker/internal/tester"
)

func TestFixedBaselineH01LongOpaquePathSegmentNeverBecomesOutputName(t *testing.T) {
	raw := "https://example.com/abcdefghijklmnop"
	got := DeriveSourceBucket(parser.SourceGroup{Kind: "subscription", Source: raw})
	want := "example.com_" + shortHash(raw)
	if got != want {
		t.Fatalf("opaque path segment leaked into bucket: got %q want %q", got, want)
	}
	readable := DeriveSourceBucket(parser.SourceGroup{Kind: "subscription", Source: "https://example.com/free-nodes/list"})
	if readable != "example.com_free-nodes_list" {
		t.Fatalf("short readable slug was unnecessarily discarded: %q", readable)
	}
}

func TestFixedBaselineH02ExplicitCSVStemIsPreserved(t *testing.T) {
	fixed := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	for _, tc := range []struct {
		name     string
		template string
		multi    bool
		want     []string
	}{
		{name: "single plain stem", template: "report.csv", want: []string{"report_20260102_030405.csv"}},
		{name: "single time template", template: "report_{time}.csv", want: []string{"report_20260102_030405.csv"}},
		{name: "multiple plain stem", template: "report.csv", multi: true, want: []string{"report_alpha_20260102_030405.csv", "report_beta_20260102_030405.csv"}},
		{name: "multiple time template", template: "report_{time}.csv", multi: true, want: []string{"report_alpha_20260102_030405.csv", "report_beta_20260102_030405.csv"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			cfg := config.DefaultConfig()
			cfg.Output.CSVFile = filepath.Join(dir, tc.template)
			cfg.Output.SplitSubdir = ""
			groups := []parser.SourceGroup{{Kind: "subscription", Source: "https://a.example/sub", Alias: "alpha", Entries: []parser.NodeEntry{{Index: 1}}}}
			reports := []tester.NodeReport{{Index: 1, Name: "a"}}
			if tc.multi {
				groups = append(groups, parser.SourceGroup{Kind: "subscription", Source: "https://b.example/sub", Alias: "beta", Entries: []parser.NodeEntry{{Index: 2}}})
				reports = append(reports, tester.NodeReport{Index: 2, Name: "b"})
			}
			res, err := writeSplitBySourceAt(cfg, groups, reports, fixed)
			if err != nil {
				t.Fatalf("split export: %v", err)
			}
			if len(res.Files) != len(tc.want) {
				t.Fatalf("got %d files, want %d: %+v", len(res.Files), len(tc.want), res.Files)
			}
			for i, f := range res.Files {
				if f.Err != nil {
					t.Fatal(f.Err)
				}
				if got := filepath.Base(f.Path); got != tc.want[i] {
					t.Fatalf("file %d = %q, want %q", i, got, tc.want[i])
				}
			}
		})
	}
}
