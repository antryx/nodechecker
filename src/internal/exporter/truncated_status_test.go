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

// 预算截断等诊断信息不写入 CSV 状态备注列。
func TestCSVOmitsStatusNotesForTruncatedRows(t *testing.T) {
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
	for _, h := range rows[0] {
		if h == "状态备注" {
			t.Fatalf("CSV must not include the status notes column: %v", rows[0])
		}
	}
	for _, row := range rows[1:] {
		for _, cell := range row {
			if strings.Contains(cell, "超出单节点总预算") || strings.Contains(cell, "正常（") {
				t.Errorf("CSV leaked status diagnostics: %q", cell)
			}
		}
	}
}
