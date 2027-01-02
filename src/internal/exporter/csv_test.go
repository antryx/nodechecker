package exporter

import (
	"bytes"
	"encoding/csv"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/antryx/nodechecker/internal/config"
	"github.com/antryx/nodechecker/internal/tester"
	"github.com/antryx/nodechecker/internal/unlock"
)

func TestWriteCSVOmitRemovedColumns(t *testing.T) {
	cfg := config.DefaultConfig()
	outPath := filepath.Join(t.TempDir(), "test.csv")
	cfg.Output.CSVFile = outPath
	cfg.Unlock.Enabled = true

	reports := []tester.NodeReport{
		{
			Index:         1,
			Name:          "测试节点01",
			Type:          "vless",
			Alive:         true,
			BandwidthMBps: 12.34,
			TTFBMs:        185,
			Region:        "JP",
			Unlocks: map[string]unlock.Result{
				"ip_native":   {RawValue: "原生"},
				"ip_usage":    {RawValue: "住宅"},
				"ip_subnet":   {RawValue: "正常"},
				"ip_anon":     {RawValue: "无"},
				"ip_abuse":    {RawValue: "无"},
			},
		},
		{
			Index:  2,
			Name:   "离线节点02",
			Type:   "ss",
			Alive:  false,
			Region: "-",
		},
	}

	written, err := WriteCSVToPath(cfg, reports, cfg.Output.CSVFile)
	if err != nil {
		t.Fatalf("WriteCSVToPath failed: %v", err)
	}

	raw, err := os.ReadFile(written)
	if err != nil {
		t.Fatalf("ReadFile failed: %v", err)
	}
	if !bytes.HasPrefix(raw, []byte{0xEF, 0xBB, 0xBF}) {
		t.Fatalf("default UTF8BOM=true CSV missing BOM prefix")
	}
	content := strings.TrimPrefix(string(raw), "\xEF\xBB\xBF")
	rows, err := csv.NewReader(strings.NewReader(content)).ReadAll()
	if err != nil {
		t.Fatalf("csv parse failed: %v", err)
	}
	if len(rows) != 3 {
		t.Fatalf("expected 3 rows (header + 2 nodes), got %d", len(rows))
	}

	headers := rows[0]
	// 禁止项只保留「曾从主表移除且不应回归」的列。
	forbidden := []string{"延迟(ms)", "P50(ms)", "P90(ms)", "IP纯净度", "IP风险", "抖动(ms)", "丢包率(%)",
		"ChatGPT网页", "Claude", "Gemini", "Netflix", "Disney+"}
	for _, col := range forbidden {
		if slices.Contains(headers, col) {
			t.Errorf("CSV header still contains removed column %q: %v", col, headers)
		}
	}

	wantPrefix := []string{"节点", "协议", "带宽(MB/s)", "TTFB(ms)", "地区", "核心归属", "接入用途", "网段特征", "匿名属性", "滥用信号"}
	for i, want := range wantPrefix {
		if i >= len(headers) {
			t.Fatalf("header[%d] missing, want %q (len=%d, full headers: %v)", i, want, len(headers), headers)
		}
		if headers[i] != want {
			t.Fatalf("header[%d] = %q, want %q (full headers: %v)", i, headers[i], want, headers)
		}
	}
	if rows[1][5] != "原生" {
		t.Errorf("核心归属 cell: got %q", rows[1][6])
	}
	if rows[1][6] != "住宅" {
		t.Errorf("接入用途 cell: got %q", rows[1][7])
	}
	if rows[1][7] != "正常" {
		t.Errorf("网段特征 cell: got %q", rows[1][8])
	}
	if rows[1][8] != "无" {
		t.Errorf("匿名属性 cell 无命中时应为「无」，got %q", rows[1][9])
	}
	if rows[1][9] != "无" {
		t.Errorf("滥用信号 cell 无命中时应为「无」，got %q", rows[1][10])
	}
	if rows[2][5] != "-" {
		t.Errorf("dead node 核心归属 cell should be '-', got %q", rows[2][6])
	}
	if rows[1][4] != "🇯🇵 JP" {
		t.Errorf("地区 cell 应为国旗+码，got %q", rows[1][5])
	}
}

func TestFormatRegion(t *testing.T) {
	cases := []struct{ in, want string }{
		{"US", "🇺🇸 US"},
		{"uk", "🇬🇧 GB"},
		{"GBR", "🇬🇧 GB"},
		{"SG", "🇸🇬 SG"},
		{"TW", "🇹🇼 TW"},
		{"", "-"},
		{"LAX", "LAX"},
	}
	for _, c := range cases {
		if got := formatRegion(c.in); got != c.want {
			t.Errorf("formatRegion(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// 风险/归属类列必须紧贴在地理基础列（「地区」及可选的「落地IP」）之后，不得被其他列穿插
func TestRiskColumnsFollowRegion(t *testing.T) {
	want := []string{"核心归属", "接入用途", "网段特征", "匿名属性", "滥用信号"}
	for _, includeIP := range []bool{false, true} {
		cfg := config.DefaultConfig()
		cfg.Unlock.Enabled = true
		cfg.Unlock.Platforms = []string{"ip_native", "ip_usage", "ip_subnet", "ip_anon", "ip_abuse"}
		cfg.Output.IncludeIPColumn = includeIP
		cfg.Output.CSVFile = filepath.Join(t.TempDir(), "all.csv")

		written, err := WriteCSVToPath(cfg, []tester.NodeReport{{Index: 1, Name: "n1", Type: "vless", Alive: true, Region: "JP", LandingIP: "1.2.3.4"}}, cfg.Output.CSVFile)
		if err != nil {
			t.Fatalf("includeIP=%v WriteCSVToPath failed: %v", includeIP, err)
		}
		raw, err := os.ReadFile(written)
		if err != nil {
			t.Fatal(err)
		}
		rows, err := csv.NewReader(strings.NewReader(strings.TrimPrefix(string(raw), "\xEF\xBB\xBF"))).ReadAll()
		if err != nil {
			t.Fatalf("csv parse failed: %v", err)
		}
		headers := rows[0]

		anchorCol := "地区"
		if includeIP {
			anchorCol = "落地IP"
		}
		anchorIdx := slices.Index(headers, anchorCol)
		if anchorIdx < 0 {
			t.Fatalf("includeIP=%v 缺少 %q 列: %v", includeIP, anchorCol, headers)
		}
		for i, col := range want {
			got := slices.Index(headers, col)
			if got != anchorIdx+1+i {
				t.Errorf("includeIP=%v %q 应位于第 %d 列，实际第 %d 列（完整: %v）", includeIP, col, anchorIdx+2+i, got+1, headers)
			}
		}
	}
}

// 配置里重复写同一平台 ID 时，不得产生重复列
func TestNoDuplicateColumns(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Output.CSVFile = filepath.Join(t.TempDir(), "dup.csv")
	cfg.Unlock.Enabled = true
	cfg.Unlock.Platforms = []string{"ip_native", "ip_native", "ip_usage", "ip_usage", "ip_usage"}

	written, err := WriteCSVToPath(cfg, []tester.NodeReport{{Index: 1, Name: "n1", Alive: true, Region: "JP"}}, cfg.Output.CSVFile)
	if err != nil {
		t.Fatalf("WriteCSVToPath failed: %v", err)
	}
	raw, _ := os.ReadFile(written)
	rows, err := csv.NewReader(strings.NewReader(strings.TrimPrefix(string(raw), "\xEF\xBB\xBF"))).ReadAll()
	if err != nil {
		t.Fatalf("csv parse failed: %v", err)
	}
	seen := map[string]int{}
	for _, h := range rows[0] {
		seen[h]++
		if seen[h] > 1 {
			t.Errorf("列 %q 重复出现 %d 次（完整: %v）", h, seen[h], rows[0])
			break
		}
	}
}

// 死节点的所有情报列必须是「-」（没测），绝不能凭空给出任何结论。
// 语义区别：节点连不上时根本没发出探测请求，填值等于把「没测」误报成「测过」。
func TestDeadNodeUnlockCellsAreDash(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Output.CSVFile = filepath.Join(t.TempDir(), "dead.csv")
	cfg.Unlock.Enabled = true

	reports := []tester.NodeReport{
		{Index: 1, Name: "死节点", Type: "ss", Alive: false, Region: "-", ErrorMsg: "连接超时"},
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
	if err != nil {
		t.Fatalf("csv parse failed: %v", err)
	}
	if len(rows) != 2 {
		t.Fatalf("expected header + 1 row, got %d", len(rows))
	}

	headers, row := rows[0], rows[1]
	if slices.Contains(headers, "状态备注") {
		t.Fatalf("CSV must not include the status notes column: %v", headers)
	}
	metaCols := map[string]bool{
		"节点": true, "协议": true, "入口地址": true, "带宽(MB/s)": true,
		"TTFB(ms)": true, "地区": true, "落地IP": true,
		"核心归属": true, "接入用途": true, "网段特征": true, "匿名属性": true,
		"滥用信号": true,
	}
	checked := 0
	for i, h := range headers {
		if metaCols[h] {
			continue
		}
		checked++
		if row[i] != "-" {
			t.Errorf("死节点的情报列 %q = %q，应为 \"-\"（没测）", h, row[i])
		}
	}
	if checked == 0 {
		t.Fatal("未检查到任何情报列，测试无效")
	}
}

func TestCSVRemovedScoreColumnsCannotBeExported(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Unlock.Enabled = true
	cfg.Unlock.Platforms = []string{"ip_native", "ip_pure_score", "ip_scam_score", "pure_score", "scamalytics_score"}
	cfg.Output.CSVFile = filepath.Join(t.TempDir(), "audit.csv")

	reports := []tester.NodeReport{
		{
			Index: 1, Name: "alive-partial", Type: "vless", Alive: true, Region: "US",
			Unlocks: map[string]unlock.Result{
				"ip_native":     {RawValue: "原生"},
				"ip_pure_score": {RawValue: ""},
				"ip_scam_score": {RawValue: "12"},
			},
		},
		{
			Index: 2, Name: "dead", Type: "ss", Alive: false, Region: "-",
		},
	}
	written, err := WriteCSVToPath(cfg, reports, cfg.Output.CSVFile)
	if err != nil {
		t.Fatalf("WriteCSVToPath failed: %v", err)
	}
	raw, _ := os.ReadFile(written)
	rows, err := csv.NewReader(strings.NewReader(strings.TrimPrefix(string(raw), "\xEF\xBB\xBF"))).ReadAll()
	if err != nil {
		t.Fatalf("csv parse failed: %v", err)
	}
	h := rows[0]
	if slices.Contains(h, "IPPure分") || slices.Contains(h, "Scam分") {
		t.Fatalf("removed score columns should not export: %v", h)
	}
	nativeCol := slices.Index(h, "核心归属")
	if nativeCol < 0 || rows[1][nativeCol] != "原生" || rows[2][nativeCol] != "-" {
		t.Errorf("retained columns changed: %v", rows)
	}
}

func TestCSVFormulaProtection(t *testing.T) {
	for _, tc := range []struct{ in, want string }{{"=1+1", "'=1+1"}, {"+abc", "'+abc"}, {"-node", "'-node"}, {"@cmd", "'@cmd"}, {"  =1", "'  =1"}, {"\tcmd", "'\tcmd"}, {"-", "-"}, {"普通节点", "普通节点"}} {
		if got := safeCSVText(tc.in); got != tc.want {
			t.Errorf("%q got %q want %q", tc.in, got, tc.want)
		}
	}
}

func TestCSVRedactsCredentialsButKeepsNodeData(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"node password=FAKE_VALUE", "node password=[已隐藏]"},
		{"node api_key=FAKE_VALUE", "node api_key=[已隐藏]"},
		{"vless", "vless"}, {"1.2.3.4:443", "1.2.3.4:443"}, {"[2001:db8::1]:443", "[2001:db8::1]:443"},
	} {
		if got := safeCSVText(tc.in); got != tc.want {
			t.Errorf("%q got %q want %q", tc.in, got, tc.want)
		}
	}
}

func TestMissingUnlockIsUnknownAndExternalCellsSafe(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Output.CSVFile = filepath.Join(t.TempDir(), "out.csv")
	cfg.Output.IncludeIPColumn = true
	cfg.Unlock.Enabled = true
	cfg.Unlock.Platforms = []string{"ip_usage", "ip_native"}
	reports := []tester.NodeReport{{Name: "n", Type: "ss", Alive: true, Region: "=REGION", LandingIP: "=IP", Unlocks: map[string]unlock.Result{"ip_native": {RawValue: "=FORMULA"}}}}
	p, e := WriteCSVToPath(cfg, reports, cfg.Output.CSVFile)
	if e != nil {
		t.Fatal(e)
	}
	b, e := os.ReadFile(p)
	if e != nil {
		t.Fatal(e)
	}
	rows, e := csv.NewReader(strings.NewReader(strings.TrimPrefix(string(b), "\xef\xbb\xbf"))).ReadAll()
	if e != nil {
		t.Fatal(e)
	}
	row := map[string]string{}
	for i, k := range rows[0] {
		row[k] = rows[1][i]
	}
	if row["接入用途"] != "-" {
		t.Fatalf("missing result shown locked: %q", row["接入用途"])
	}
	for _, k := range []string{"地区", "落地IP", "核心归属"} {
		v, ok := row[k]
		if !ok {
			t.Fatalf("missing column %s in %v", k, rows[0])
		}
		if !strings.HasPrefix(v, "'") {
			t.Fatalf("formula %s unprotected: %q", k, v)
		}
	}
}

func TestWriteCSVDeduplicatesCanonicalPlatformIDs(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Output.CSVFile = filepath.Join(t.TempDir(), "alias.csv")
	cfg.Unlock.Enabled = true
	cfg.Unlock.Platforms = []string{"ip_usage", "IP_USAGE", "ip_native", "IP_Native"}

	p, err := WriteCSVToPath(cfg, []tester.NodeReport{{Name: "n", Type: "ss", Alive: true, Region: "US"}}, cfg.Output.CSVFile)
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := csv.NewReader(strings.NewReader(strings.TrimPrefix(string(b), "\xEF\xBB\xBF"))).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	counts := map[string]int{}
	for _, h := range rows[0] {
		counts[h]++
	}
	for _, col := range []string{"接入用途", "核心归属"} {
		if counts[col] != 1 {
			t.Errorf("column %q appeared %d times, want 1 (headers: %v)", col, counts[col], rows[0])
		}
	}
}
