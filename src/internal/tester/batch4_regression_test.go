package tester

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/antryx/nodechecker/internal/config"
	"github.com/antryx/nodechecker/internal/debuglog"
	"github.com/antryx/nodechecker/internal/parser"
)

func TestB4KernelLogCaptureSeparatedFromTraceFlag(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Advanced.DebugKeepMihomoLogs = true
	sink, err := debuglog.Init(debuglog.Options{Enabled: true, Dir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	r := NewRunner(cfg)
	r.SetDiagnostics(sink, true)
	if !r.captureKernelLogs {
		t.Fatal("SetDiagnostics(sink, true) should default captureKernelLogs=true for backward compatibility")
	}
	r.SetKernelLogCapture(false)
	if r.captureKernelLogs || !r.debug {
		t.Fatalf("expected debug=true captureKernelLogs=false, got debug=%v captureKernelLogs=%v", r.debug, r.captureKernelLogs)
	}

	// 即使 DebugKeepMihomoLogs=true，关闭内核采集后也不得写入 kernel_logs。
	entry := parser.NodeEntry{
		Index:     1,
		Name:      "bad-node",
		Type:      "unsupported-b4",
		RawConfig: map[string]any{"name": "bad-node", "type": "unsupported-b4", "server": "127.0.0.1", "port": 1},
	}
	_ = r.testSingleNodeWithHosts(context.Background(), entry, nil)
	files, err := filepath.Glob(filepath.Join(sink.RunDir(), "node-traces", "*.json"))
	if err != nil || len(files) != 1 {
		t.Fatalf("expected 1 trace file, got %v err=%v", files, err)
	}
	raw, err := os.ReadFile(files[0])
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), `"kernel_logs"`) {
		t.Fatalf("unexpected kernel_logs when SetKernelLogCapture(false): %s", raw)
	}
}
