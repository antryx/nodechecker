package exporter

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/antryx/nodechecker/internal/config"
	"github.com/antryx/nodechecker/internal/parser"
	"github.com/antryx/nodechecker/internal/redact"
	"github.com/antryx/nodechecker/internal/tester"
)

func readCSV(t *testing.T, path string) [][]string {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	if !bytes.HasPrefix(raw, []byte{0xEF, 0xBB, 0xBF}) {
		t.Fatalf("%s missing expected UTF-8 BOM prefix", path)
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
	// 分源导出的文件名默认自带时间戳：<来源>_<YYYYMMDD_HHMMSS>.csv
	expect := map[string][]string{
		"result_机场A":       {"A-1", "A-2"},
		"result_nodes.txt": {"B-1", "B-2", "B-3"},
		"result_手动节点":      {"M-1"},
	}
	entries, statErr := os.ReadDir(dir)
	if statErr != nil {
		t.Fatal(statErr)
	}
	for prefix, names := range expect {
		rx := regexp.MustCompile("^" + regexp.QuoteMeta(prefix) + "_\\d{8}_\\d{6}\\.csv$")
		found := ""
		for _, e := range entries {
			if rx.MatchString(e.Name()) {
				if found != "" {
					t.Fatalf("来源 %s 产生了多个时间戳文件", prefix)
				}
				found = e.Name()
			}
		}
		if found == "" {
			t.Fatalf("缺少来源 %s 的时间戳拆分文件", prefix)
		}
		rows := readCSV(t, filepath.Join(dir, found))
		if len(rows) != len(names)+1 {
			t.Fatalf("%s 行数 = %d, want %d", found, len(rows), len(names)+1)
		}
		for i, want := range names {
			if rows[i+1][0] != want {
				t.Errorf("%s 第 %d 行节点 = %q, want %q", found, i+1, rows[i+1][0], want)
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
		base := filepath.Base(f.Path)
		if !regexp.MustCompile(`^out_同名(_\d+)?_\d{8}_\d{6}\.csv$`).MatchString(base) && !strings.HasPrefix(base, "out_同名_") {
			t.Errorf("{source} 占位符未生效，got %s", f.Path)
		}
		if regexp.MustCompile(`^out_同名.*_\d{8}_\d{6}\.csv$`).MatchString(base) == false {
			t.Errorf("文件名缺少时间戳，got %s", base)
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
		"CON": "_CON", "con.csv": "_con.csv", "COM1": "_COM1", "COM¹": "_COM¹", "lpt².txt": "_lpt².txt", "LPT³": "_LPT³", "lpt9.txt": "_lpt9.txt", "COM10": "COM10", "AUX": "_AUX",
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
	cfg.Output.CSVFile = filepath.Join(t.TempDir(), "{source}.csv")
	groups := []parser.SourceGroup{{Kind: "subscription", Source: "https://example.test", Alias: "CON.csv", Entries: []parser.NodeEntry{{Index: 1, Name: "node"}}}}
	reports := []tester.NodeReport{{Index: 1, Name: "node", Alive: true, Region: "US"}}
	result, err := WriteSplitBySource(cfg, groups, reports)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Files) != 1 || result.Files[0].Err != nil {
		t.Fatalf("unexpected export result: %+v", result)
	}
	if got := filepath.Base(result.Files[0].Path); !regexp.MustCompile(`^_CON\.csv_\d{8}_\d{6}\.csv$`).MatchString(got) {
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
	cfg.Output.CSVFile = filepath.Join(dir, "output", "{source}.csv")
	groups := []parser.SourceGroup{{Kind: "subscription", Source: "https://example.test", Alias: "订阅", Entries: []parser.NodeEntry{{Index: 1, Name: "节点"}}}}
	reports := []tester.NodeReport{{Index: 1, Name: "节点", Alive: false, Region: "-"}}
	result, err := WriteSplitBySource(cfg, groups, reports)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Files) != 1 || result.Files[0].Err != nil {
		t.Fatalf("export: %+v", result)
	}
	rxChinese := regexp.MustCompile(`^订阅_\d{8}_\d{6}\.csv$`)
	entries, err := os.ReadDir(filepath.Join(dir, "output"))
	if err != nil {
		t.Fatal(err)
	}
	foundCn := ""
	for _, e := range entries {
		if rxChinese.MatchString(e.Name()) {
			foundCn = e.Name()
		}
	}
	if foundCn == "" {
		t.Fatalf("missing 订阅 timestamped csv in %v", entries)
	}
	rows := readCSV(t, filepath.Join(dir, "output", foundCn))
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
	// 显式 result.csv 主干保留；多来源在它后面追加各自的稳定桶名，
	// 别名仍然优先，且令牌（token= / key=）与通用段不会进入文件名。
	want := []string{"result_example.com_private", "result_EXAMPLE.com_other", "result_example.com_3", "result_example.com_third", "result_我的机场"}
	for i, f := range result.Files {
		if f.Err != nil {
			t.Fatal(f.Err)
		}
		base := filepath.Base(f.Path)
		rx := regexp.MustCompile(`^` + regexp.QuoteMeta(want[i]) + `_\d{8}_\d{6}\.csv$`)
		if got := base; !rx.MatchString(got) {
			t.Errorf("file %d = %q want %q with timestamp", i, got, want[i]+"_<ts>.csv")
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

func TestSplitTimeOnlyTemplateKeepsTimestamp(t *testing.T) {
	dir := t.TempDir()
	cfg := config.DefaultConfig()
	cfg.Output.CSVFile = filepath.Join(dir, "result_{time}.csv")

	groups := []parser.SourceGroup{
		{Kind: "subscription", Source: "https://timeonly.example/sub", Alias: "时间测试", Entries: []parser.NodeEntry{{Index: 1}}},
	}
	reports := []tester.NodeReport{{Index: 1, Name: "node", Alive: true, Region: "HK"}}
	res, err := WriteSplitBySource(cfg, groups, reports)
	if err != nil {
		t.Fatalf("split: %v", err)
	}
	if len(res.Files) != 1 || res.Files[0].Err != nil {
		t.Fatalf("result: %+v", res)
	}
	base := filepath.Base(res.Files[0].Path)
	if !regexp.MustCompile(`^result_\d{8}_\d{6}\.csv$`).MatchString(base) {
		t.Fatalf("{time} 模板应保留用户主干并替换时间戳，got %q", base)
	}
}

func TestSplitCSVFileNestedDirectories(t *testing.T) {
	fixed := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	groups := []parser.SourceGroup{
		{Kind: "subscription", Source: "https://example.test/sub", Alias: "节点源", Entries: []parser.NodeEntry{{Index: 1, Name: "n1"}}},
	}
	reports := []tester.NodeReport{{Index: 1, Name: "n1", Alive: true, Region: "US"}}
	for _, tc := range []struct {
		name, template, dir, file string
	}{
		{"plain", "batch1/result.csv", "batch1", "result_20261217_120000.csv"},
		{"nested", "2026/daily/report_{time}.csv", "2026/daily", "report_20261217_120000.csv"},
		{"source directory", "reports/{source}/batch/result.csv", "reports/节点源/batch", "result_20261217_120000.csv"},
		{"time directory", "reports/{time}/{source}.csv", "reports/20261217_120000", "节点源_20261217_120000.csv"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			base := t.TempDir()
			cfg := config.DefaultConfig()
			cfg.Output.CSVFile = filepath.Join(base, filepath.FromSlash(tc.template))
			res, err := writeSplitBySourceAt(cfg, groups, reports, fixed)
			if err != nil || len(res.Files) != 1 || res.Files[0].Err != nil {
				t.Fatalf("template=%q: res=%+v err=%v", tc.template, res, err)
			}
			want := filepath.Join(base, filepath.FromSlash(tc.dir), tc.file)
			if got := res.Files[0].Path; got != want {
				t.Fatalf("path=%q, want %q", got, want)
			}
			if rows := readCSV(t, want); len(rows) != 2 || rows[1][0] != "n1" {
				t.Fatalf("rows: %v", rows)
			}
		})
	}
}

func TestSplitNestedCSVFileDoesNotOverwriteInput(t *testing.T) {
	fixed := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	base := t.TempDir()
	input := filepath.Join(base, "reports", "nested", "result_20261217_120000.csv")
	if err := os.MkdirAll(filepath.Dir(input), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(input, []byte("original input"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := config.DefaultConfig()
	cfg.Output.CSVFile = filepath.Join(base, "reports", "nested", "result.csv")
	groups := []parser.SourceGroup{{Kind: "file", Source: input, Entries: []parser.NodeEntry{{Index: 1, Name: "n1"}}}}
	res, err := writeSplitBySourceAt(cfg, groups, []tester.NodeReport{{Index: 1, Name: "n1"}}, fixed)
	if err == nil || res == nil || res.TotalFiles != 0 || res.WriteFailures != 1 || len(res.Files) != 1 || res.Files[0].Err == nil || !strings.Contains(res.Files[0].Err.Error(), "输出路径与输入文件相同") {
		t.Fatalf("expected input/output conflict: res=%+v err=%v", res, err)
	}
	if data, err := os.ReadFile(input); err != nil || string(data) != "original input" {
		t.Fatalf("input was modified: %q, %v", data, err)
	}
}

func TestSplitBatch4Regressions(t *testing.T) {
	fixedNow := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)

	// B4-BUG-02: 别名含已登记敏感值时，导出文件名不得保留敏感值。
	secret := "FAKEaliasSecret7788"
	redact.SetSubscriptionSecrets([]string{"https://example.com/sub?token=" + secret})
	defer redact.SetSubscriptionSecrets(nil)
	cfg2 := config.DefaultConfig()
	cfg2.Output.CSVFile = filepath.Join(t.TempDir(), "result.csv")
	res2, err := writeSplitBySourceAt(cfg2, []parser.SourceGroup{{
		Kind: "subscription", Source: "https://example.com/sub?token=" + secret, Alias: "ali-" + secret,
		Entries: []parser.NodeEntry{{Index: 1, Name: "n1"}},
	}}, []tester.NodeReport{{Index: 1, Name: "n1"}}, fixedNow)
	if err != nil {
		t.Fatalf("B4-BUG-02 write failed: %v", err)
	}
	if strings.Contains(res2.Files[0].Path, secret) {
		t.Fatalf("B4-BUG-02 secret leaked in filename: %q", res2.Files[0].Path)
	}

	// B4-BUG-05: 上标数字保留名在来源文件名中仍应被安全化。
	for _, bad := range []string{"COM¹", "lpt².txt", "LPT³"} {
		if got := SanitizeSourceName(bad); got != "_"+bad {
			t.Errorf("B4-BUG-05 SanitizeSourceName(%q) = %q", bad, got)
		}
	}

	// B4-BUG-06: 60 个 4 字节 Unicode 字符拼接时间戳和扩展名后不得超过 255 字节。
	cfg6 := config.DefaultConfig()
	cfg6.Output.CSVFile = filepath.Join(t.TempDir(), "result.csv")
	emojiAlias := strings.Repeat("🚀", 60)
	res6, err := writeSplitBySourceAt(cfg6, []parser.SourceGroup{{
		Kind: "subscription", Source: "https://emoji.example/sub", Alias: emojiAlias,
		Entries: []parser.NodeEntry{{Index: 1, Name: "n1"}},
	}}, []tester.NodeReport{{Index: 1, Name: "n1"}}, fixedNow)
	if err != nil {
		t.Fatalf("B4-BUG-06 emoji alias write failed: %v", err)
	}
	if n := len(filepath.Base(res6.Files[0].Path)); n > 255 {
		t.Fatalf("B4-BUG-06 filename too long: %d bytes", n)
	}

	// B4-BUG-07: {source} 在目录中时，OutputDir 应指向实际存在的公共父目录，摘要展示相对路径。
	dir7 := t.TempDir()
	cfg7 := config.DefaultConfig()
	cfg7.Output.CSVFile = filepath.Join(dir7, "{source}", "batch", "result.csv")
	res7, err := writeSplitBySourceAt(cfg7, []parser.SourceGroup{{
		Kind: "subscription", Source: "https://a.example/sub", Alias: "SrcA",
		Entries: []parser.NodeEntry{{Index: 1, Name: "n1"}},
	}}, []tester.NodeReport{{Index: 1, Name: "n1"}}, fixedNow)
	if err != nil {
		t.Fatalf("B4-BUG-07 failed: %v", err)
	}
	if filepath.Clean(res7.OutputDir) != filepath.Clean(dir7) {
		t.Fatalf("B4-BUG-07 OutputDir = %q, want %q", res7.OutputDir, dir7)
	}
	if got := summaryDisplayPath(res7.OutputDir, res7.Files[0].Path); got != filepath.Join("SrcA", "batch", "result_20261217_120000.csv") {
		t.Fatalf("B4-BUG-07 summaryDisplayPath = %q", got)
	}

	// B4-BUG-08: 无扩展名且含 {source} 的模板应补齐 .csv（即使域名本身含点）。
	for _, tmpl := range []string{"{source}_noext", "{source}", "{source}/noext"} {
		cfg8 := config.DefaultConfig()
		cfg8.Output.CSVFile = filepath.Join(t.TempDir(), tmpl)
		res8, err := writeSplitBySourceAt(cfg8, []parser.SourceGroup{{
			Kind: "subscription", Source: "https://raw.githubusercontent.com/u/r/s",
			Entries: []parser.NodeEntry{{Index: 1, Name: "n1"}},
		}}, []tester.NodeReport{{Index: 1, Name: "n1"}}, fixedNow)
		if err != nil {
			t.Fatalf("B4-BUG-08 tmpl=%q failed: %v", tmpl, err)
		}
		if ext := filepath.Ext(res8.Files[0].Path); ext != ".csv" {
			t.Fatalf("B4-BUG-08 tmpl=%q got ext=%q path=%q", tmpl, ext, res8.Files[0].Path)
		}
	}

	// B4-PERF-01: 多份同名来源递增后缀不重名。
	cfgP := config.DefaultConfig()
	cfgP.Output.CSVFile = filepath.Join(t.TempDir(), "result.csv")
	var groups []parser.SourceGroup
	var reps []tester.NodeReport
	for i := 1; i <= 5; i++ {
		groups = append(groups, parser.SourceGroup{
			Kind: "subscription", Source: fmt.Sprintf("https://dup.example/s%d", i), Alias: "dup",
			Entries: []parser.NodeEntry{{Index: i, Name: "n"}},
		})
		reps = append(reps, tester.NodeReport{Index: i, Name: "n"})
	}
	resP, err := writeSplitBySourceAt(cfgP, groups, reps, fixedNow)
	if err != nil || resP.TotalFiles != 5 {
		t.Fatalf("B4-PERF-01 err=%v res=%+v", err, resP)
	}
	seenPaths := map[string]bool{}
	for _, f := range resP.Files {
		if seenPaths[f.Path] {
			t.Fatalf("B4-PERF-01 duplicate path: %s", f.Path)
		}
		seenPaths[f.Path] = true
	}
}
