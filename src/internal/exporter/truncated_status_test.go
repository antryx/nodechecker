package exporter

import (
	"encoding/csv"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/antryx/nodechecker/internal/config"
	"github.com/antryx/nodechecker/internal/tester"
)

// 预算截断的节点状态列：仍是「正常」，但必须注明超出单节点总预算及未完成的阶段
func TestStatusColumnExplainsBudgetTruncation(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Output.CSVFile = filepath.Join(t.TempDir(), "budget.csv")
	cfg.Unlock.Enabled = false

	reports := []tester.NodeReport{
		{Index: 1, Name: "完整节点", Type: "ss", Alive: true, Region: "JP", BandwidthMBps: 3.2},
		{Index: 2, Name: "截断节点", Type: "ss", Alive: true, Region: "JP", Truncated: true, TruncatedStage: "带宽测速"},
		{Index: 3, Name: "阶段缺失", Type: "ss", Alive: true, Region: "JP", Truncated: true},
	}

	written, err := WriteCSVToPath(cfg, reports, cfg.Output.CSVFile)
	if err != nil {
		t.Fatalf("WriteCSVToPath failed: %v", err)
	}
	raw, err := os.ReadFile(written)
	if err != nil {
		t.Fatalf("ReadFile failed: %v", err)
	}
	rows, err := csv.NewReader(strings.NewReader(strings.TrimPrefix(string(raw), "\xEF\xBB\xBF"))).ReadAll()
	if err != nil || len(rows) != 4 {
		t.Fatalf("csv parse failed: rows=%d err=%v", len(rows), err)
	}
	statusIdx := -1
	for i, h := range rows[0] {
		if h == "状态备注" {
			statusIdx = i
		}
	}
	if statusIdx < 0 {
		t.Fatalf("status column missing: %v", rows[0])
	}
	want := []string{
		"正常",
		"正常（超出单节点总预算：带宽测速未完成）",
		"正常（超出单节点总预算：后续阶段未完成）",
	}
	for i, w := range want {
		if got := rows[i+1][statusIdx]; got != w {
			t.Errorf("row %d status = %q, want %q", i+1, got, w)
		}
	}
}
