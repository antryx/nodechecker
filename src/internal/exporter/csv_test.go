package exporter

import (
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
			P95Ms:         99,
			Region:        "JP",
			Unlocks: map[string]unlock.Result{
				"ip_native":   {RawValue: "原生 IP"},
				"ip_usage":    {RawValue: "住宅 IP"},
				"ip_badges":   {RawValue: "无"},
				"chatgpt_web": {Status: unlock.StatusUnlocked, Region: "JP"},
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
	content := strings.TrimPrefix(string(raw), "\xEF\xBB\xBF")
	rows, err := csv.NewReader(strings.NewReader(content)).ReadAll()
	if err != nil {
		t.Fatalf("csv parse failed: %v", err)
	}
	if len(rows) != 3 {
		t.Fatalf("expected 3 rows (header + 2 nodes), got %d", len(rows))
	}

	headers := rows[0]
	// 注意：P95(ms) 现已是正式列（替换原「抖动(ms)」），故不再列入禁止项。
	// 禁止项只保留「曾从主表移除且不应回归」的列。
	forbidden := []string{"延迟(ms)", "P50(ms)", "P90(ms)", "IP纯净度", "IP风险", "抖动(ms)", "丢包率(%)"}
	for _, col := range forbidden {
		if slices.Contains(headers, col) {
			t.Errorf("CSV header still contains removed column %q: %v", col, headers)
		}
	}

	wantPrefix := []string{"节点", "协议", "带宽(MB/s)", "TTFB(ms)", "P95(ms)", "地区", "核心归属", "接入用途", "IP标签", "ChatGPT网页"}
	for i, want := range wantPrefix {
		if i >= len(headers) || headers[i] != want {
			t.Fatalf("header[%d] = %q, want %q (full headers: %v)", i, headers[i], want, headers)
		}
	}
	if rows[1][6] != "原生 IP" {
		t.Errorf("核心归属 cell: got %q", rows[1][6])
	}
	if rows[1][7] != "住宅 IP" {
		t.Errorf("接入用途 cell: got %q", rows[1][7])
	}
	if rows[1][8] != "无" {
		t.Errorf("IP标签 cell 无徽章时应为「无」，got %q", rows[1][8])
	}
	if rows[2][6] != "-" {
		t.Errorf("dead node 核心归属 cell should be '-', got %q", rows[2][6])
	}
	if rows[1][5] != "🇯🇵 JP" {
		t.Errorf("地区 cell 应为国旗+码，got %q", rows[1][5])
	}
	if rows[1][9] != "√" {
		t.Errorf("解锁 cell 应只有符号，got %q", rows[1][9])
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

// 风险/归属类列必须紧跟在「地区」右侧，不得穿插在媒体解锁列中间
func TestRiskColumnsFollowRegion(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Unlock.Enabled = true
	cfg.Unlock.EnableAllPlatforms = true
	cfg.Unlock.Platforms = []string{"ip_native", "ip_usage", "ip_badges"}
	cfg.Output.CSVFile = filepath.Join(t.TempDir(), "all.csv")

	written, err := WriteCSVToPath(cfg, []tester.NodeReport{{Index: 1, Name: "n1", Type: "vless", Alive: true, Region: "JP"}}, cfg.Output.CSVFile)
	if err != nil {
		t.Fatalf("WriteCSVToPath failed: %v", err)
	}
	raw, _ := os.ReadFile(written)
	rows, err := csv.NewReader(strings.NewReader(strings.TrimPrefix(string(raw), "\xEF\xBB\xBF"))).ReadAll()
	if err != nil {
		t.Fatalf("csv parse failed: %v", err)
	}
	headers := rows[0]

	regIdx := slices.Index(headers, "地区")
	if regIdx < 0 {
		t.Fatal("缺少「地区」列")
	}
	want := []string{"核心归属", "接入用途", "IP标签"}
	for i, col := range want {
		got := slices.Index(headers, col)
		if got != regIdx+1+i {
			t.Errorf("%q 应位于第 %d 列，实际第 %d 列（完整: %v）", col, regIdx+2+i, got+1, headers)
		}
	}
	// 媒体列不得出现在 risk 列之前
	if firstMedia := regIdx + 1 + len(want); firstMedia < len(headers) {
		if slices.Contains(want, headers[firstMedia]) {
			t.Errorf("媒体列位置异常: %v", headers)
		}
	}
}

// 配置里重复写同一平台 ID 时，不得产生重复列
func TestNoDuplicateColumns(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Output.CSVFile = filepath.Join(t.TempDir(), "dup.csv")
	cfg.Unlock.Enabled = true
	cfg.Unlock.Platforms = []string{"ip_native", "ip_native", "netflix", "netflix", "netflix"}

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

// 死节点的所有解锁列必须是「-」（没测），绝不能是「×」（被封）。
// 语义区别：节点连不上时根本没发出探测请求，填 × 等于把「没测」误报成「被封」。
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
	metaCols := map[string]bool{
		"节点": true, "协议": true, "入口地址": true, "带宽(MB/s)": true,
		"TTFB(ms)": true, "P95(ms)": true, "地区": true, "落地IP": true,
		"核心归属": true, "接入用途": true, "IP标签": true, "状态备注": true,
	}
	checked := 0
	for i, h := range headers {
		if metaCols[h] {
			continue
		}
		checked++
		if row[i] != "-" {
			t.Errorf("死节点的解锁列 %q = %q，应为 \"-\"（没测）", h, row[i])
		}
	}
	if checked == 0 {
		t.Fatal("未检查到任何解锁列，测试无效")
	}
}

func TestCSVFormulaProtection(t *testing.T) {
	for _, tc := range []struct{ in, want string }{{"=1+1", "'=1+1"}, {"+abc", "'+abc"}, {"-node", "'-node"}, {"@cmd", "'@cmd"}, {"  =1", "'  =1"}, {"\tcmd", "'\tcmd"}, {"-", "-"}, {"普通节点", "普通节点"}} {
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
	cfg.Unlock.EnableAllPlatforms = false
	cfg.Unlock.Platforms = []string{"chatgpt_web", "ip_native"}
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
	if row["ChatGPT网页"] != "-" {
		t.Fatalf("missing result shown locked: %q", row["ChatGPT网页"])
	}
	for _, k := range []string{"地区", "核心归属"} {
		if !strings.HasPrefix(row[k], "'") {
			t.Fatalf("formula %s unprotected: %q", k, row[k])
		}
	}
}

func TestWriteCSVDeduplicatesPlatformAliases(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Output.CSVFile = filepath.Join(t.TempDir(), "alias.csv")
	cfg.Unlock.Enabled = true
	cfg.Unlock.EnableAllPlatforms = false
	cfg.Unlock.Platforms = []string{"chatgpt", "chatgpt_web", "Netflix", "netflix"}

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
	for _, col := range []string{"ChatGPT网页", "Netflix"} {
		if counts[col] != 1 {
			t.Errorf("column %q appeared %d times, want 1 (headers: %v)", col, counts[col], rows[0])
		}
	}
}

func TestCSVStatusDistinguishesZeroBandwidthFailure(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Output.CSVFile = filepath.Join(t.TempDir(), "status.csv")
	cfg.Output.IncludeStatusColumn = true
	cfg.Unlock.Enabled = false

	reports := []tester.NodeReport{
		{Index: 1, Name: "normal", Type: "ss", Alive: true, Region: "US", BandwidthMBps: 5.0},
		{Index: 2, Name: "zero-speed", Type: "ss", Alive: true, Region: "NL", BandwidthMBps: 0, SpeedFailed: true},
		{Index: 3, Name: "truncated", Type: "ss", Alive: true, Region: "JP", BandwidthMBps: 0, Truncated: true, TruncatedStage: "带宽测速", SpeedFailed: true},
	}
	p, err := WriteCSVToPath(cfg, reports, cfg.Output.CSVFile)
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
	statusIdx := slices.Index(rows[0], "状态备注")
	if statusIdx < 0 {
		t.Fatalf("missing 状态备注 column: %v", rows[0])
	}
	if rows[1][statusIdx] != "正常" {
		t.Errorf("normal status = %q", rows[1][statusIdx])
	}
	if rows[2][statusIdx] != "正常（测速失败/带宽为0）" {
		t.Errorf("zero-speed status = %q", rows[2][statusIdx])
	}
	if rows[3][statusIdx] != "正常（超出单节点总预算：带宽测速未完成）" {
		t.Errorf("truncated status = %q", rows[3][statusIdx])
	}
}
