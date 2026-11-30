package exporter

import (
	"encoding/csv"
	"github.com/user/node-checker/internal/config"
	"github.com/user/node-checker/internal/parser"
	"github.com/user/node-checker/internal/tester"
	"github.com/user/node-checker/internal/unlock"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAuditUnknownRegionAndP95Export(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Output.UTF8BOM = false
	cfg.Unlock.Enabled = true
	cfg.Unlock.EnableAllPlatforms = false
	cfg.Unlock.Platforms = []string{"netflix"}
	p := filepath.Join(t.TempDir(), "x.csv")
	reports := []tester.NodeReport{{Index: 1, Name: "unknown", Alive: true, Region: "-", P95Ms: 14, P95Samples: 1, Unlocks: map[string]unlock.Result{"netflix": {Status: unlock.StatusUnlocked}}}, {Index: 2, Name: "known", Alive: true, Region: "US", P95Ms: 40, P95Samples: 20, Unlocks: map[string]unlock.Result{"netflix": {Status: unlock.StatusUnlocked}}}}
	if _, err := WriteCSVToPath(cfg, reports, p); err != nil {
		t.Fatal(err)
	}
	f, _ := os.Open(p)
	defer f.Close()
	rows, err := csv.NewReader(f).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	index := map[string]int{}
	for i, h := range rows[0] {
		index[h] = i
	}
	for _, x := range []struct {
		row       int
		col, want string
	}{{1, "地区", "-"}, {1, "Netflix", "-"}, {1, "P95(ms)", "-"}, {2, "Netflix", "√"}, {2, "P95(ms)", "40"}} {
		if got := rows[x.row][index[x.col]]; got != x.want {
			t.Fatalf("row %d col %s got %q want %q", x.row, x.col, got, x.want)
		}
	}
}
func TestAuditPartialFailureAndInputProtection(t *testing.T) {
	dir := t.TempDir()
	cfg := config.DefaultConfig()
	cfg.Output.CSVFile = filepath.Join(dir, "out.csv")
	if err := os.Mkdir(filepath.Join(dir, "bad.csv"), 0700); err != nil {
		t.Fatal(err)
	}
	groups := []parser.SourceGroup{{Kind: "file", Source: filepath.Join(dir, "bad.csv"), Alias: "bad", Entries: []parser.NodeEntry{{Index: 1}}}, {Kind: "file", Source: "irrelevant", Alias: "good", Entries: []parser.NodeEntry{{Index: 2}}}}
	res, err := WriteSplitBySource(cfg, groups, []tester.NodeReport{{Index: 1, Name: "bad"}, {Index: 2, Name: "good"}})
	if err == nil || res.TotalFiles != 1 || res.Files[0].Err == nil || res.Files[1].Err != nil {
		t.Fatalf("err=%v res=%+v", err, res)
	}
	if _, statErr := os.Stat(filepath.Join(dir, "_split_index.md")); !os.IsNotExist(statErr) {
		t.Fatalf("unexpected index: %v", statErr)
	}
	if !strings.Contains(err.Error(), "未能导出") {
		t.Fatalf("missing overall failure: %v", err)
	}

}
func TestAuditFailedSourceWarnsOldCSV(t *testing.T) {
	dir := t.TempDir()
	cfg := config.DefaultConfig()
	cfg.Output.CSVFile = filepath.Join(dir, "out.csv")
	old := filepath.Join(dir, "old.csv")
	os.WriteFile(old, []byte("historic"), 0600)
	groups := []parser.SourceGroup{{Kind: "subscription", Source: "https://example.com/secret", Alias: "old", Err: "offline"}}
	res, err := WriteSplitBySource(cfg, groups, nil)
	if err == nil || !strings.Contains(res.Files[0].Skipped, "旧 CSV") {
		t.Fatalf("%+v %v", res, err)
	}
	data, _ := os.ReadFile(old)
	if string(data) != "historic" {
		t.Fatal("old file modified")
	}
}
func TestAuditAtomicWriteKeepsOriginalOnRenameFailure(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "existing.csv")
	if err := os.Mkdir(target, 0700); err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultConfig()
	if _, err := WriteCSVToPath(cfg, nil, target); err == nil {
		t.Fatal("expected failure")
	}
	if st, err := os.Stat(target); err != nil || !st.IsDir() {
		t.Fatal("original target damaged")
	}
	matches, _ := filepath.Glob(filepath.Join(dir, ".node-checker-*.tmp"))
	if len(matches) != 0 {
		t.Fatal("temporary file remains")
	}
}
