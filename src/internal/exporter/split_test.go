package exporter

import (
	"encoding/csv"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/user/node-checker/internal/config"
	"github.com/user/node-checker/internal/parser"
	"github.com/user/node-checker/internal/tester"
)

func readCSV(t *testing.T, path string) [][]string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	rows, err := csv.NewReader(strings.NewReader(strings.TrimPrefix(string(raw), "\xEF\xBB\xBF"))).ReadAll()
	if err != nil {
		t.Fatalf("parse csv %s: %v", path, err)
	}
	return rows
}

func TestWriteSplitBySource(t *testing.T) {
	dir := t.TempDir()
	cfg := config.DefaultConfig()
	cfg.Output.CSVFile = filepath.Join(dir, "result.csv")
	cfg.Output.SplitBySource = true
	cfg.Output.SplitSubdir = ""

	reports := []tester.NodeReport{
		{Index: 1, Name: "A-1", Type: "vless", Alive: true, Region: "HK"},
		{Index: 2, Name: "A-2", Type: "vless", Alive: false, Region: "-"},
		{Index: 3, Name: "B-1", Type: "ss", Alive: true, Region: "JP"},
		{Index: 4, Name: "B-2", Type: "ss", Alive: true, Region: "JP"},
		{Index: 5, Name: "B-3", Type: "ss", Alive: true, Region: "JP"},
		{Index: 6, Name: "M-1", Type: "trojan", Alive: true, Region: "US"},
	}

	groups := []parser.SourceGroup{
		{Kind: "subscription", Source: "https://a.example.com/sub?token=secret", Alias: "机场A",
			Entries: []parser.NodeEntry{{Index: 1, Name: "A-1"}, {Index: 2, Name: "A-2"}}},
		{Kind: "file", Source: "nodes.txt",
			Entries: []parser.NodeEntry{{Index: 3, Name: "B-1"}, {Index: 4, Name: "B-2"}, {Index: 5, Name: "B-3"}}},
		{Kind: "manual", Source: "manual_nodes",
			Entries: []parser.NodeEntry{{Index: 6, Name: "M-1"}}},
	}

	res, err := WriteSplitBySource(cfg, groups, reports)
	if err != nil {
		t.Fatalf("WriteSplitBySource: %v", err)
	}
	if res.TotalFiles != 3 {
		t.Fatalf("expected 3 files, got %d", res.TotalFiles)
	}

	// 每份文件行数 = 该来源节点数 + 1 行表头，且节点顺序原样保留
	expect := map[string][]string{
		"机场A.csv":       {"A-1", "A-2"},
		"nodes.txt.csv": {"B-1", "B-2", "B-3"},
		"手动节点.csv":      {"M-1"},
	}
	for file, names := range expect {
		path := filepath.Join(dir, file)
		if _, statErr := os.Stat(path); statErr != nil {
			t.Fatalf("缺少拆分文件 %s: %v", file, statErr)
		}
		rows := readCSV(t, path)
		if len(rows) != len(names)+1 {
			t.Fatalf("%s 行数 = %d, want %d", file, len(rows), len(names)+1)
		}
		for i, want := range names {
			if rows[i+1][0] != want {
				t.Errorf("%s 第 %d 行节点 = %q, want %q", file, i+1, rows[i+1][0], want)
			}
		}
	}

	// 不生成索引或其他附加文件。
	files, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(files) != 3 {
		t.Fatalf("unexpected output files: %v", files)
	}
	if _, err := os.Stat(filepath.Join(dir, "_split_index.md")); !os.IsNotExist(err) {
		t.Fatalf("unexpected index: %v", err)
	}

}

func TestSplitNameCollisionAndPlaceholder(t *testing.T) {
	dir := t.TempDir()
	cfg := config.DefaultConfig()
	cfg.Output.CSVFile = filepath.Join(dir, "out_{source}.csv")
	cfg.Output.SplitBySource = true

	reports := []tester.NodeReport{
		{Index: 1, Name: "x1", Alive: true, Region: "HK"},
		{Index: 2, Name: "x2", Alive: true, Region: "HK"},
	}
	groups := []parser.SourceGroup{
		{Kind: "file", Source: "a.txt", Alias: "同名", Entries: []parser.NodeEntry{{Index: 1}}},
		{Kind: "file", Source: "b.txt", Alias: "同名", Entries: []parser.NodeEntry{{Index: 2}}},
	}
	res, err := WriteSplitBySource(cfg, groups, reports)
	if err != nil {
		t.Fatalf("split: %v", err)
	}
	seen := map[string]bool{}
	for _, f := range res.Files {
		base := filepath.Base(f.Path)
		if seen[base] {
			t.Fatalf("重名来源产生了相同文件名: %s", base)
		}
		seen[base] = true
	}
	for _, f := range res.Files {
		if !strings.HasPrefix(filepath.Base(f.Path), "out_同名") {
			t.Errorf("{source} 占位符未生效，got %s", f.Path)
		}
	}
}

func TestSplitSkipsEmptySource(t *testing.T) {
	dir := t.TempDir()
	cfg := config.DefaultConfig()
	cfg.Output.CSVFile = filepath.Join(dir, "r.csv")
	groups := []parser.SourceGroup{
		{Kind: "subscription", Source: "https://bad.example.com/x", Err: "HTTP 状态码 403"},
	}
	res, err := WriteSplitBySource(cfg, groups, nil)
	if err == nil {
		t.Fatal("failed source must return an error")
	}
	if res.TotalFiles != 0 || len(res.Files) != 1 {
		t.Fatalf("unexpected result: %+v", res)
	}
	if !strings.Contains(res.Files[0].Skipped, "403") {
		t.Errorf("应保留失败原因, got %q", res.Files[0].Skipped)
	}
}

func TestSanitizeSourceName(t *testing.T) {
	cases := map[string]string{
		"CON": "_CON", "con.csv": "_con.csv", "COM1": "_COM1", "lpt9.txt": "_lpt9.txt", "COM10": "COM10", "AUX": "_AUX",
		"机场A":                          "机场A",
		"a/b:c*d?e":                    "a_b_c_d_e",
		"https://x.com/api/v1/sub?t=1": "https___x.com_api_v1_sub_t=1",
		"   ":                          "source",
		"":                             "source",
	}
	for in, want := range cases {
		if got := SanitizeSourceName(in); got != want {
			t.Errorf("SanitizeSourceName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSplitWindowsReservedSource(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Output.CSVFile = filepath.Join(t.TempDir(), "result.csv")
	groups := []parser.SourceGroup{{Kind: "subscription", Source: "https://example.test", Alias: "CON.csv", Entries: []parser.NodeEntry{{Index: 1, Name: "node"}}}}
	reports := []tester.NodeReport{{Index: 1, Name: "node", Alive: true, Region: "US"}}
	result, err := WriteSplitBySource(cfg, groups, reports)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Files) != 1 || result.Files[0].Err != nil {
		t.Fatalf("unexpected export result: %+v", result)
	}
	if got := filepath.Base(result.Files[0].Path); got != "_CON.csv.csv" {
		t.Fatalf("filename: %q", got)
	}
	rows := readCSV(t, result.Files[0].Path)
	if len(rows) != 2 || rows[1][0] != "node" {
		t.Fatalf("unexpected rows: %v", rows)
	}
}

func TestSplitOutputDirectoryCreated(t *testing.T) {
	dir := t.TempDir()
	cfg := config.DefaultConfig()
	cfg.Output.CSVFile = filepath.Join(dir, "output", "result.csv")
	groups := []parser.SourceGroup{{Kind: "subscription", Source: "https://example.test", Alias: "订阅", Entries: []parser.NodeEntry{{Index: 1, Name: "节点"}}}}
	reports := []tester.NodeReport{{Index: 1, Name: "节点", Alive: false, Region: "-"}}
	result, err := WriteSplitBySource(cfg, groups, reports)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Files) != 1 || result.Files[0].Err != nil {
		t.Fatalf("export: %+v", result)
	}
	for _, name := range []string{"订阅.csv"} {
		if _, err := os.Stat(filepath.Join(dir, "output", name)); err != nil {
			t.Fatalf("missing %s: %v", name, err)
		}
	}
	rows := readCSV(t, filepath.Join(dir, "output", "订阅.csv"))
	if len(rows) != 2 || rows[1][0] != "节点" {
		t.Fatalf("rows: %v", rows)
	}
}

func TestSplitSubscriptionDomainNamesAndCollisions(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Output.CSVFile = filepath.Join(t.TempDir(), "result.csv")
	groups := []parser.SourceGroup{
		{Kind: "subscription", Source: "https://example.com/private/secret?token=one", Entries: []parser.NodeEntry{{Index: 1}}},
		{Kind: "subscription", Source: "https://EXAMPLE.com/other?key=two", Entries: []parser.NodeEntry{{Index: 2}}},
		{Kind: "subscription", Source: "https://other.test/path", Alias: "example.com_3", Entries: []parser.NodeEntry{{Index: 3}}},
		{Kind: "subscription", Source: "https://example.com/third", Entries: []parser.NodeEntry{{Index: 4}}},
		{Kind: "subscription", Source: "https://private.example/path", Alias: "我的机场", Entries: []parser.NodeEntry{{Index: 5}}},
	}
	reports := []tester.NodeReport{{Index: 1, Name: "a"}, {Index: 2, Name: "b"}, {Index: 3, Name: "c"}, {Index: 4, Name: "d"}, {Index: 5, Name: "e"}}
	result, err := WriteSplitBySource(cfg, groups, reports)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"example.com.csv", "EXAMPLE.com_2.csv", "example.com_3.csv", "example.com_4.csv", "我的机场.csv"}
	for i, f := range result.Files {
		if f.Err != nil {
			t.Fatal(f.Err)
		}
		if got := filepath.Base(f.Path); got != want[i] {
			t.Errorf("file %d = %q want %q", i, got, want[i])
		}
		rows := readCSV(t, f.Path)
		if len(rows) != 2 || rows[1][0] != reports[i].Name {
			t.Errorf("file %d rows: %v", i, rows)
		}
	}
}

func TestSourcePlaceholderDirectoryDoesNotOverwrite(t *testing.T) {
	dir := t.TempDir()
	cfg := config.DefaultConfig()
	cfg.Output.CSVFile = filepath.Join(dir, "{source}", "result.csv")
	groups := []parser.SourceGroup{{Kind: "subscription", Source: "https://a.example/sub", Entries: []parser.NodeEntry{{Index: 1}}}, {Kind: "subscription", Source: "https://b.example/sub", Entries: []parser.NodeEntry{{Index: 2}}}}
	reports := []tester.NodeReport{{Index: 1, Name: "first"}, {Index: 2, Name: "second"}}
	res, err := WriteSplitBySource(cfg, groups, reports)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Files) != 2 || res.Files[0].Path == res.Files[1].Path {
		t.Fatalf("paths: %+v", res.Files)
	}
	for i, f := range res.Files {
		if f.Err != nil {
			t.Fatal(f.Err)
		}
		rows := readCSV(t, f.Path)
		if len(rows) != 2 || rows[1][0] != reports[i].Name {
			t.Fatalf("file %d rows=%v", i, rows)
		}
	}
}
