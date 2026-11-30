package exporter

import (
	"encoding/csv"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/user/node-checker/internal/config"
	"github.com/user/node-checker/internal/tester"
	"github.com/user/node-checker/internal/unlock"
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
	forbidden := []string{"延迟(ms)", "P50(ms)", "P90(ms)", "IP纯净度", "IP风险", "抖动(ms)"}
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

func TestSpeedNoteColumn(t *testing.T) {
	cfg := config.DefaultConfig()
	cases := []struct {
		name string
		rep  tester.NodeReport
		want string
	}{
		{"信息行", tester.NodeReport{FailureKind: "placeholder"}, "未测速（订阅信息行）"},
		{"死节点", tester.NodeReport{Alive: false}, "-"},
		{"触顶", tester.NodeReport{Alive: true, BandwidthMBps: 20.7, SpeedCapped: true}, "触顶（已用满下载预算）"},
		{"正常", tester.NodeReport{Alive: true, BandwidthMBps: 6.1}, "正常"},
		{"无速率", tester.NodeReport{Alive: true}, "无速率"},
	}
	for _, tc := range cases {
		if got := speedNote(cfg, tc.rep); got != tc.want {
			t.Errorf("%s: got %q want %q", tc.name, got, tc.want)
		}
	}
	off := config.DefaultConfig()
	off.SpeedTest.Enabled = false
	if got := speedNote(off, tester.NodeReport{Alive: true, BandwidthMBps: 3}); got != "未测速" {
		t.Errorf("关闭测速时应输出未测速，got %q", got)
	}
}

func TestCSVSpeedNoteColumn(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Output.CSVFile = filepath.Join(t.TempDir(), "out.csv")
	cfg.Unlock.Enabled = false
	reports := []tester.NodeReport{
		{Name: "capped", Type: "vless", Alive: true, Region: "US", BandwidthMBps: 20.7, SpeedCapped: true},
		{Name: "normal", Type: "vless", Alive: true, Region: "JP", BandwidthMBps: 6.1},
		{Name: "剩余流量：72.04 GB", Type: "vless", Alive: false, FailureKind: "placeholder", ErrorMsg: "订阅信息行（未测速）"},
		{Name: "dead", Type: "vless", Alive: false, ErrorMsg: "连接超时"},
	}
	path, err := WriteCSVToPath(cfg, reports, cfg.Output.CSVFile)
	if err != nil {
		t.Fatalf("WriteCSVToPath failed: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("ReadFile failed: %v", err)
	}
	rows, err := csv.NewReader(strings.NewReader(strings.TrimPrefix(string(raw), "\xEF\xBB\xBF"))).ReadAll()
	if err != nil {
		t.Fatalf("csv parse failed: %v", err)
	}
	idx := -1
	for i, h := range rows[0] {
		if h == "测速说明" {
			idx = i
		}
	}
	if idx < 0 {
		t.Fatal("缺少「测速说明」列")
	}
	want := []string{"触顶（已用满下载预算）", "正常", "未测速（订阅信息行）", "-"}
	for i, w := range want {
		if rows[i+1][idx] != w {
			t.Errorf("第 %d 行测速说明 = %q，want %q", i+1, rows[i+1][idx], w)
		}
	}

	// 关掉该列后不应再出现
	cfg.Output.IncludeSpeedNoteColumn = false
	cfg.Output.CSVFile = filepath.Join(t.TempDir(), "out2.csv")
	p2, err := WriteCSVToPath(cfg, reports, cfg.Output.CSVFile)
	if err != nil {
		t.Fatalf("WriteCSVToPath failed: %v", err)
	}
	raw2, _ := os.ReadFile(p2)
	if strings.Contains(string(raw2), "测速说明") {
		t.Error("关闭 include_speed_note_column 后仍输出了该列")
	}
}
