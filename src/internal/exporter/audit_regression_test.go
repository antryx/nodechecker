package exporter

import (
	"encoding/csv"
	"github.com/antryx/nodechecker/internal/config"
	"github.com/antryx/nodechecker/internal/parser"
	"github.com/antryx/nodechecker/internal/tester"
	"github.com/antryx/nodechecker/internal/unlock"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestAuditUnknownRegionAndP95Export 覆盖「地区未知 + 存活」这一组合：
// 地区与 P95 因为样本不足仍是占位符，但解锁结果是真跑出来的，必须照常输出（旧期望把它锁成了 "-"）。
func TestAuditUnknownRegionAndP95Export(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Output.UTF8BOM = false
	cfg.Unlock.Enabled = true
	cfg.Unlock.Platforms = []string{"netflix"}
	p := filepath.Join(t.TempDir(), "x.csv")
	reports := []tester.NodeReport{{Index: 1, Name: "unknown", Alive: true, Region: "-", P95Ms: 14, P95Samples: 1, Unlocks: map[string]unlock.Result{"netflix": {Status: unlock.StatusUnlocked}}}, {Index: 2, Name: "known", Alive: true, Region: "US", P95Ms: 40, P95Samples: 20, Unlocks: map[string]unlock.Result{"netflix": {Status: unlock.StatusUnlocked}}}}
	if _, err := WriteCSVToPath(cfg, reports, p); err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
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
	}{{1, "地区", "-"}, {1, "Netflix", "√"}, {1, "P95(ms)", "-"}, {2, "Netflix", "√"}, {2, "P95(ms)", "40"}} {
		colIdx, ok := index[x.col]
		if !ok {
			t.Fatalf("missing column %q in headers %v", x.col, rows[0])
		}
		if x.row >= len(rows) || colIdx >= len(rows[x.row]) {
			t.Fatalf("row %d col %d out of range (rows=%d)", x.row, colIdx, len(rows))
		}
		if got := rows[x.row][colIdx]; got != x.want {
			t.Fatalf("row %d col %s got %q want %q", x.row, x.col, got, x.want)
		}
	}
}
func TestAuditPartialFailureAndInputProtection(t *testing.T) {
	dir := t.TempDir()
	cfg := config.DefaultConfig()
	cfg.Output.CSVFile = filepath.Join(dir, "{source}", "result.csv")
	// 来源别名 bad 的导出目录为 dir/bad；放同名文件使 MkdirAll 失败，注入单来源导出失败
	// （时间戳文件名修复后，输出与输入同名不可能再自然发生，因此不能再依赖文件名碰撞注入失败）
	if err := os.WriteFile(filepath.Join(dir, "bad"), []byte("trap"), 0600); err != nil {
		t.Fatal(err)
	}
	groups := []parser.SourceGroup{{Kind: "file", Source: "nodes.txt", Alias: "bad", Entries: []parser.NodeEntry{{Index: 1}}}, {Kind: "file", Source: "irrelevant", Alias: "good", Entries: []parser.NodeEntry{{Index: 2}}}}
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
func TestAuditFailedSourceLeavesOldCSVUntouched(t *testing.T) {
	dir := t.TempDir()
	fixedNow := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	cfg := config.DefaultConfig()
	cfg.Output.CSVFile = filepath.Join(dir, "out.csv")
	old := filepath.Join(dir, "out_20261217_120000.csv")
	if err := os.WriteFile(old, []byte("historic"), 0600); err != nil {
		t.Fatal(err)
	}
	groups := []parser.SourceGroup{{Kind: "subscription", Source: "https://example.com/secret", Alias: "old", Err: "offline"}}
	res, err := writeSplitBySourceAt(cfg, groups, nil, fixedNow)
	if err == nil {
		t.Fatalf("expected error for all-failed sources, res=%+v", res)
	}
	if !strings.Contains(res.Files[0].Skipped, "解析失败: offline") || !strings.Contains(res.Files[0].Skipped, "同名旧 CSV 未更新") {
		t.Fatalf("unexpected skipped message: %q", res.Files[0].Skipped)
	}
	data, err := os.ReadFile(old)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "historic" {
		t.Fatal("old file modified")
	}
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("unexpected files created: entries=%v err=%v", entries, err)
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
