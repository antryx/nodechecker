package exporter

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/antryx/nodechecker/internal/config"
	"github.com/antryx/nodechecker/internal/tester"
)

func TestCSVFileModeIsPrivate(t *testing.T) {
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
	if mode := info.Mode().Perm(); mode&0o077 != 0 {
		t.Fatalf("CSV 权限 = %04o, 不应对组或其他用户开放", mode)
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
