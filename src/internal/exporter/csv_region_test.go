package exporter

import (
	"encoding/csv"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/antryx/nodechecker/internal/config"
	"github.com/antryx/nodechecker/internal/tester"
	"github.com/antryx/nodechecker/internal/unlock"
)

func unlockedReport(name, region string) tester.NodeReport {
	rep := tester.NodeReport{
		Index: 1, Name: name, Type: "ss", Server: "1.2.3.4:8388",
		Alive: true, Region: region,
		BandwidthMBps: 1.5, TTFBMs: 50, P95Samples: 30, P95Ms: 40,
	}
	rep.Unlocks = map[string]unlock.Result{
		"chatgpt_web": {
			PlatformID: "chatgpt_web", ColumnName: "ChatGPT网页",
			Status: unlock.StatusUnlocked, Region: "US", Note: "无会员", Evidence: "probe",
		},
	}
	return rep
}

// TestCSVKeepsUnlockResultWhenRegionUnknown 锁住「地区识别失败但节点存活时解锁结果被写成 -」的回归。
func TestCSVKeepsUnlockResultWhenRegionUnknown(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Normalize()
	cfg.Unlock.Platforms = []string{"chatgpt_web"}
	cfg.Output.UTF8BOM = false
	outPath := filepath.Join(t.TempDir(), "unknown-region.csv")
	cfg.Output.CSVFile = outPath

	if _, err := WriteCSVToPath(cfg, []tester.NodeReport{unlockedReport("no-region", "-")}, outPath); err != nil {
		t.Fatalf("WriteCSVToPath: %v", err)
	}
	f, err := os.Open(outPath)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	rows, err := csv.NewReader(f).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("rows = %d, want 2（表头 + 1 行）", len(rows))
	}
	header, row := rows[0], rows[1]
	col := -1
	for i, h := range header {
		if h == "ChatGPT网页" {
			col = i
		}
	}
	if col < 0 {
		t.Fatalf("找不到 ChatGPT网页 列: %v", header)
	}
	if got := row[col]; got == "-" {
		t.Fatalf("地区未知时解锁结果被丢弃（单元格 = %q），期望输出真实结论", got)
	}
	if !strings.Contains(row[col], "√") {
		t.Fatalf("单元格 = %q, 期望包含 √", row[col])
	}
	// 地区列本身仍应是占位符
	for i, h := range header {
		if h == "地区" && row[i] != "-" {
			t.Fatalf("地区 = %q, want -", row[i])
		}
	}
}

// TestCSVFileModeIsReadable 锁住「产出 CSV 权限是 0600」的回归（Windows 无 Unix 权限位，跳过）。
func TestCSVFileModeIsReadable(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows 不使用 Unix 权限位")
	}
	cfg := config.DefaultConfig()
	cfg.Normalize()
	outPath := filepath.Join(t.TempDir(), "perm.csv")
	cfg.Output.CSVFile = outPath

	if _, err := WriteCSVToPath(cfg, []tester.NodeReport{{Index: 1, Name: "n1", Type: "ss", Alive: false, Region: "-"}}, outPath); err != nil {
		t.Fatalf("WriteCSVToPath: %v", err)
	}
	info, err := os.Stat(outPath)
	if err != nil {
		t.Fatal(err)
	}
	if mode := info.Mode().Perm(); mode != 0o644 {
		t.Fatalf("CSV 权限 = %04o, want 0644", mode)
	}
}

// TestCSVOverwriteKeepsExistingMode 确认覆盖既有文件时不擅自放大权限。
func TestCSVOverwriteKeepsExistingMode(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows 不使用 Unix 权限位")
	}
	cfg := config.DefaultConfig()
	cfg.Normalize()
	outPath := filepath.Join(t.TempDir(), "existing.csv")
	cfg.Output.CSVFile = outPath
	if err := os.WriteFile(outPath, []byte("old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := WriteCSVToPath(cfg, []tester.NodeReport{{Index: 1, Name: "n1", Type: "ss", Alive: false, Region: "-"}}, outPath); err != nil {
		t.Fatalf("WriteCSVToPath: %v", err)
	}
	info, err := os.Stat(outPath)
	if err != nil {
		t.Fatal(err)
	}
	if mode := info.Mode().Perm(); mode != 0o600 {
		t.Fatalf("覆盖后权限 = %04o, want 0600（沿用原权限）", mode)
	}
}
