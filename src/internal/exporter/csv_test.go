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
	cfg.Unlock.Platforms = slices.Insert(cfg.Unlock.Platforms, slices.Index(cfg.Unlock.Platforms, "ip_abuse")+1, "ip_coverage")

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
				"ip_native":   {RawValue: "原生"},
				"ip_usage":    {RawValue: "住宅"},
				"ip_subnet":   {RawValue: "正常"},
				"ip_anon":     {RawValue: "无"},
				"ip_abuse":    {RawValue: "无"},
				"ip_coverage": {RawValue: "5/5源"},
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
	// 注意：P95(ms) 现已是正式列（替换原「抖动(ms)」），故不再列入禁止项。
	// 禁止项只保留「曾从主表移除且不应回归」的列。
	forbidden := []string{"延迟(ms)", "P50(ms)", "P90(ms)", "IP纯净度", "IP风险", "抖动(ms)", "丢包率(%)"}
	for _, col := range forbidden {
		if slices.Contains(headers, col) {
			t.Errorf("CSV header still contains removed column %q: %v", col, headers)
		}
	}

	wantPrefix := []string{"节点", "协议", "带宽(MB/s)", "TTFB(ms)", "P95(ms)", "地区", "核心归属", "接入用途", "网段特征", "匿名属性", "滥用信号", "核验覆盖", "ChatGPT网页"}
	for i, want := range wantPrefix {
		if i >= len(headers) {
			t.Fatalf("header[%d] missing, want %q (len=%d, full headers: %v)", i, want, len(headers), headers)
		}
		if headers[i] != want {
			t.Fatalf("header[%d] = %q, want %q (full headers: %v)", i, headers[i], want, headers)
		}
	}
	if rows[1][6] != "原生" {
		t.Errorf("核心归属 cell: got %q", rows[1][6])
	}
	if rows[1][7] != "住宅" {
		t.Errorf("接入用途 cell: got %q", rows[1][7])
	}
	if rows[1][8] != "正常" {
		t.Errorf("网段特征 cell: got %q", rows[1][8])
	}
	if rows[1][9] != "无" {
		t.Errorf("匿名属性 cell 无命中时应为「无」，got %q", rows[1][9])
	}
	if rows[1][10] != "无" {
		t.Errorf("滥用信号 cell 无命中时应为「无」，got %q", rows[1][10])
	}
	if rows[1][11] != "5/5源" {
		t.Errorf("核验覆盖 cell: got %q", rows[1][11])
	}
	if rows[2][6] != "-" {
		t.Errorf("dead node 核心归属 cell should be '-', got %q", rows[2][6])
	}
	if rows[1][5] != "🇯🇵 JP" {
		t.Errorf("地区 cell 应为国旗+码，got %q", rows[1][5])
	}
	if rows[1][12] != "√" {
		t.Errorf("解锁 cell 应只有符号，got %q", rows[1][12])
	}
}

func TestCSVIPCoverageConfig(t *testing.T) {
	for _, tc := range []struct {
		name, yaml string
		want       bool
	}{
		{"default", "unlock: {}\n", false},
		{"unknown switch alone", "unlock:\n  show_ip_coverage: true\n", false},
		{"unknown switch does not suppress explicit list", "unlock:\n  show_ip_coverage: false\n  platforms: [ip_native, ip_coverage]\n", true},
		{"explicit ID remains opt-in", "unlock:\n  platforms: [ip_native, ip_coverage]\n", true},
		{"old alias is ignored", "unlock:\n  platforms: [ip_native, ip_cov]\n", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := config.LoadBytes([]byte(tc.yaml))
			if err != nil {
				t.Fatal(err)
			}
			cfg.Output.CSVFile = filepath.Join(t.TempDir(), "coverage.csv")
			reports := []tester.NodeReport{{Index: 1, Name: "n", Type: "ss", Alive: true, Unlocks: map[string]unlock.Result{
				"ip_native": {RawValue: "原生"}, "ip_coverage": {RawValue: "5/5源"},
			}}}
			path, err := WriteCSVToPath(cfg, reports, cfg.Output.CSVFile)
			if err != nil {
				t.Fatal(err)
			}
			raw, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			rows, err := csv.NewReader(strings.NewReader(strings.TrimPrefix(string(raw), "\xEF\xBB\xBF"))).ReadAll()
			if err != nil || len(rows) != 2 {
				t.Fatalf("rows=%v err=%v", rows, err)
			}
			col := slices.Index(rows[0], "核验覆盖")
			if (col >= 0) != tc.want {
				t.Fatalf("coverage column=%d, want %v: %v", col, tc.want, rows[0])
			}
			if tc.name == "default" && (len(rows[0]) != 16 || slices.Contains(rows[0], "IPPure分") || slices.Contains(rows[0], "Scam分")) {
				t.Fatalf("default CSV should have 16 columns without raw score columns: %v", rows[0])
			}
			if tc.want && rows[1][col] != "5/5源" {
				t.Fatalf("coverage cell=%q", rows[1][col])
			}
			if !slices.Contains(rows[0], "核心归属") || !slices.Contains(rows[1], "原生") {
				t.Fatalf("other IP columns must remain: %v", rows)
			}
		})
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

// 风险/归属类列排在地理基础列（「地区」及可选的「落地IP」）之后、媒体解锁列之前，不得穿插在媒体解锁列中间
func TestRiskColumnsFollowRegion(t *testing.T) {
	want := []string{"核心归属", "接入用途", "网段特征", "匿名属性", "滥用信号", "核验覆盖"}
	for _, includeIP := range []bool{false, true} {
		cfg := config.DefaultConfig()
		cfg.Unlock.Enabled = true
		cfg.Unlock.Platforms = []string{"chatgpt_web", "gemini", "claude", "netflix", "disney", "ip_native", "ip_usage", "ip_subnet", "ip_anon", "ip_abuse", "ip_coverage"}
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
		if firstMedia := anchorIdx + 1 + len(want); firstMedia < len(headers) {
			if slices.Contains(want, headers[firstMedia]) {
				t.Errorf("includeIP=%v 媒体列位置异常: %v", includeIP, headers)
			}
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
	if slices.Contains(headers, "状态备注") {
		t.Fatalf("CSV must not include the status notes column: %v", headers)
	}
	metaCols := map[string]bool{
		"节点": true, "协议": true, "入口地址": true, "带宽(MB/s)": true,
		"TTFB(ms)": true, "P95(ms)": true, "地区": true, "落地IP": true,
		"核心归属": true, "接入用途": true, "网段特征": true, "匿名属性": true,
		"滥用信号": true, "核验覆盖": true, "ASN/机构": true,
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

func TestCSVRemovedScoreColumnsCannotBeExported(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Unlock.Enabled = true
	cfg.Unlock.Platforms = []string{"ip_native", "ip_pure_score", "ip_scam_score", "pure_score", "scamalytics_score", "ip_asn"}
	cfg.Output.CSVFile = filepath.Join(t.TempDir(), "audit.csv")

	reports := []tester.NodeReport{
		{
			Index: 1, Name: "alive-partial", Type: "vless", Alive: true, Region: "US",
			Unlocks: map[string]unlock.Result{
				"ip_native":     {RawValue: "原生"},
				"ip_pure_score": {RawValue: "", AllowEmpty: true},
				"ip_scam_score": {RawValue: "12", AllowEmpty: true},
				"ip_asn":        {RawValue: "AS20473 Vultr", AllowEmpty: true},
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
	asnCol := slices.Index(h, "ASN/机构")
	if slices.Contains(h, "IPPure分") || slices.Contains(h, "Scam分") || asnCol < 0 {
		t.Fatalf("removed score columns should not export; ASN should remain: %v", h)
	}
	if rows[1][asnCol] != "AS20473 Vultr" || rows[2][asnCol] != "" {
		t.Errorf("ASN optional values changed: %v", rows)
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

func TestOptionalBlankColumnsStayBlankWhenUnavailable(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Output.UTF8BOM = false
	cfg.Unlock.Enabled = true
	cfg.Unlock.Platforms = []string{"ip_pure_score", "ip_scam_score", "ip_asn"}
	p := filepath.Join(t.TempDir(), "opt.csv")
	reports := []tester.NodeReport{
		{
			Index:  1,
			Name:   "unavailable",
			Alive:  true,
			Region: "US",
			Unlocks: map[string]unlock.Result{
				"ip_pure_score": {RawValue: "-"},
				"ip_scam_score": {Status: unlock.StatusSkipped},
			},
		},
		{
			Index:  2,
			Name:   "zero",
			Alive:  true,
			Region: "US",
			Unlocks: map[string]unlock.Result{
				"ip_pure_score": {RawValue: "0", AllowEmpty: true},
				"ip_scam_score": {RawValue: "12", AllowEmpty: true},
				"ip_asn":        {RawValue: "AS15169", AllowEmpty: true},
			},
		},
	}
	written, err := WriteCSVToPath(cfg, reports, p)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(written)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.HasPrefix(raw, []byte{0xEF, 0xBB, 0xBF}) {
		t.Fatalf("UTF8BOM=false CSV must not include BOM prefix")
	}
	rows, err := csv.NewReader(bytes.NewReader(raw)).ReadAll()
	if err != nil || len(rows) != 3 {
		t.Fatalf("rows=%v err=%v", rows, err)
	}
	idx := map[string]int{}
	for i, h := range rows[0] {
		idx[h] = i
	}
	for _, h := range []string{"IPPure分", "Scam分"} {
		if _, ok := idx[h]; ok {
			t.Fatalf("removed score column %q in %v", h, rows[0])
		}
	}
	col, ok := idx["ASN/机构"]
	if !ok {
		t.Fatalf("missing ASN in %v", rows[0])
	}
	if got := rows[1][col]; got != "" {
		t.Errorf("unavailable ASN = %q, want empty", got)
	}
	if rows[2][col] != "AS15169" {
		t.Errorf("valid optional ASN altered: %v", rows[2])
	}
}

func TestWriteCSVDeduplicatesCanonicalPlatformIDs(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Output.CSVFile = filepath.Join(t.TempDir(), "alias.csv")
	cfg.Unlock.Enabled = true
	cfg.Unlock.Platforms = []string{"chatgpt", "chatgpt_web", "ChatGPT_WEB", "Netflix", "netflix"}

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

func TestCSVShowUnlockRegionGatedByProvenance(t *testing.T) {
	platforms := []string{"ip_native", "chatgpt_web", "gemini", "claude", "netflix", "disney"}
	reports := []tester.NodeReport{
		{
			Index: 1, Name: "de-evidenced", Type: "vless", Alive: true, Region: "DE", BandwidthMBps: 3.2,
			Unlocks: map[string]unlock.Result{
				"ip_native":   {Status: unlock.StatusUnlocked, RawValue: "原生"},
				"chatgpt_web": {Status: unlock.StatusUnlocked, Region: "DE", RegionSource: "openai_compliance"},
				"gemini":      {Status: unlock.StatusUnlocked, Region: "DEU", RegionSource: "gemini_page"},
				"claude":      {Status: unlock.StatusUnlocked, Region: "DE", RegionSource: "anthropic_api", Note: "风控未验证"},
				"netflix":     {Status: unlock.StatusUnlocked, Region: "DE", RegionSource: "netflix_request_country", Note: "仅自制"},
				"disney":      {Status: unlock.StatusLocked},
			},
		},
		{
			Index: 2, Name: "it-mixed", Type: "vless", Alive: true, Region: "IT", BandwidthMBps: 1.1,
			Unlocks: map[string]unlock.Result{
				"chatgpt_web": {Status: unlock.StatusUnlocked, Region: "IT", RegionSource: "openai_compliance", Note: "风控未验证"},
				"gemini":      {Status: unlock.StatusError, Reason: "bot_detected"},
				"netflix":     {Status: unlock.StatusUnlocked, Note: "仅自制"},
				"disney":      {Status: unlock.StatusError, Reason: "insufficient_evidence"},
			},
		},
		{
			Index: 3, Name: "dead-node", Type: "ss", Alive: false, Region: "-", ErrorMsg: "dial failed",
		},
	}

	readRows := func(t *testing.T, path string) [][]string {
		t.Helper()
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		rows, err := csv.NewReader(strings.NewReader(strings.TrimPrefix(string(b), "\xEF\xBB\xBF"))).ReadAll()
		if err != nil {
			t.Fatal(err)
		}
		return rows
	}

	cfg := config.DefaultConfig()
	cfg.Unlock.Enabled = true
	cfg.Unlock.Platforms = platforms
	withRegion := filepath.Join(t.TempDir(), "with_region.csv")
	cfg.Output.CSVFile = withRegion
	if _, err := WriteCSVToPath(cfg, reports, withRegion); err != nil {
		t.Fatal(err)
	}
	rowsOn := readRows(t, withRegion)

	symbolOnly := filepath.Join(t.TempDir(), "symbol_only.csv")
	cfg.Output.ShowUnlockRegion = false
	cfg.Output.CSVFile = symbolOnly
	if _, err := WriteCSVToPath(cfg, reports, symbolOnly); err != nil {
		t.Fatal(err)
	}
	rowsOff := readRows(t, symbolOnly)

	wantOn := map[string][3]string{
		"ip_native":   {"原生", "-", "-"},
		"chatgpt_web": {"√ DE", "√ IT", "-"},
		"gemini":      {"√ DE", "-", "-"},
		"claude":      {"√", "-", "-"},
		"netflix":     {"√(仅自制) DE", "√(仅自制)", "-"},
		"disney":      {"×", "-", "-"},
	}
	wantOff := map[string][3]string{
		"ip_native":   {"原生", "-", "-"},
		"chatgpt_web": {"√", "√", "-"},
		"gemini":      {"√", "-", "-"},
		"claude":      {"√", "-", "-"},
		"netflix":     {"√(仅自制)", "√(仅自制)", "-"},
		"disney":      {"×", "-", "-"},
	}
	header := map[string]string{
		"ip_native": "核心归属", "chatgpt_web": "ChatGPT网页",
		"gemini": "Gemini", "claude": "Claude",
		"netflix": "Netflix", "disney": "Disney+",
	}
	if slices.Contains(rowsOn[0], "状态备注") {
		t.Fatalf("CSV must not include the status notes column: %v", rowsOn[0])
	}
	if len(rowsOn) != len(rowsOff) || len(rowsOn) < 4 {
		t.Fatalf("row count mismatch: on=%d off=%d", len(rowsOn), len(rowsOff))
	}
	for id, want := range wantOn {
		colOn := slices.Index(rowsOn[0], header[id])
		colOff := slices.Index(rowsOff[0], header[id])
		if colOn < 0 || colOff < 0 {
			t.Fatalf("missing column %s (%s): on=%v off=%v", id, header[id], rowsOn[0], rowsOff[0])
		}
		offWant := wantOff[id]
		for r := range 3 {
			if got := rowsOn[r+1][colOn]; got != want[r] {
				t.Errorf("show_unlock_region=true %s row%d = %q, want %q", id, r+1, got, want[r])
			}
			if got := rowsOff[r+1][colOff]; got != offWant[r] {
				t.Errorf("show_unlock_region=false %s row%d = %q, want %q", id, r+1, got, offWant[r])
			}
		}
	}

}
