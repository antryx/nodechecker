package exporter

import (
	"encoding/csv"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/antryx/nodechecker/internal/config"
	"github.com/antryx/nodechecker/internal/tester"
	"github.com/antryx/nodechecker/internal/unlock"
)

func TestSkipIfDeadUnreachableReportWritesDashThroughCSV(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Unlock.Enabled = true
	cfg.Unlock.Platforms = []string{"netflix"}
	cfg.Output.UTF8BOM = false
	outPath := filepath.Join(t.TempDir(), "skip-if-dead.csv")

	report := tester.NodeReport{
		Index: 1, Name: "dead", Type: "http", Alive: false, Region: "-",
		Unlocks: map[string]unlock.Result{
			"netflix": {PlatformID: "netflix", Status: unlock.StatusError, Err: errors.New("proxy refused"), Reason: "network error"},
		},
	}
	if _, err := WriteCSVToPath(cfg, []tester.NodeReport{report}, outPath); err != nil {
		t.Fatalf("WriteCSVToPath: %v", err)
	}
	file, err := os.Open(outPath)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	rows, err := csv.NewReader(file).ReadAll()
	if err != nil {
		t.Fatalf("read generated CSV: %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("generated CSV rows = %d, want header + one node", len(rows))
	}
	platform, ok := unlock.GetPlatform("netflix")
	if !ok {
		t.Fatal("netflix platform definition missing")
	}
	column := -1
	for i, header := range rows[0] {
		if header == platform.ColumnName {
			column = i
			break
		}
	}
	if column < 0 || column >= len(rows[1]) {
		t.Fatalf("Netflix column missing from header %v", rows[0])
	}
	if got := rows[1][column]; got != "-" {
		t.Fatalf("unreachable node exported Netflix cell %q, want '-'", got)
	}
}
