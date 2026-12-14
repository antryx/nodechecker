package tester

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/antryx/nodechecker/internal/debuglog"
	"github.com/antryx/nodechecker/internal/parser"
)

func TestCancelledQueuedDuplicatesHaveIndependentTraces(t *testing.T) {
	cfg := skipIfDeadConfig(true)
	sink, err := debuglog.Init(debuglog.Options{Enabled: true, Dir: t.TempDir(), MaxLogLines: 20})
	if err != nil {
		t.Fatal(err)
	}
	first, err := sink.AddSource("source-a", []int{1})
	if err != nil {
		t.Fatal(err)
	}
	second, err := sink.AddSource("source-b", []int{2})
	if err != nil {
		t.Fatal(err)
	}
	a := deadTestEntry("127.0.0.1", 9)
	b := a
	b.Index, b.Name = 2, "duplicate"
	runner := NewRunner(cfg)
	runner.SetDiagnostics(sink, true)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	reports := runner.RunAll(ctx, []parser.NodeEntry{a, b}, nil)
	if len(reports) != 2 || reports[0].FailureKind != "cancelled" || reports[1].FailureKind != "cancelled" || runner.ReusedRowCount() != 0 {
		t.Fatalf("unexpected cancellation results: %+v, reused=%d", reports, runner.ReusedRowCount())
	}
	for _, child := range []*debuglog.Sink{first, second} {
		files, err := filepath.Glob(filepath.Join(child.RunDir(), "node-traces", "*.json"))
		if err != nil || len(files) != 1 {
			t.Fatalf("missing independent trace: %v, %v", files, err)
		}
		raw, err := os.ReadFile(files[0])
		if err != nil {
			t.Fatal(err)
		}
		var trace debuglog.NodeTrace
		if err := json.Unmarshal(raw, &trace); err != nil {
			t.Fatal(err)
		}
		if trace.Attempts != 0 || len(trace.Stages) != 1 || trace.Stages[0].OK || strings.Contains(trace.Stages[0].Detail, "node-traces/") {
			t.Fatalf("incorrect cancellation trace: %+v", trace)
		}
	}
}

func TestLatencyDisabledStillSkipsConfirmedDead(t *testing.T) {
	pHost, pPort, _ := startPoisonProxy(t)
	cfg := skipIfDeadConfig(true)
	cfg.Latency.Enabled = false
	rep := NewRunner(cfg).testSingleNode(context.Background(), deadTestEntry(pHost, pPort))
	if rep.Alive || rep.FailureKind != "network" || len(rep.Unlocks) != 0 || rep.BandwidthMBps != 0 || rep.Truncated {
		t.Fatalf("dead node should skip unlock and speed: %+v", rep)
	}
}

func TestLatencyDisabledGeoFailureDoesNotImplyDead(t *testing.T) {
	pHost, pPort := startAlwaysOKProxy(t)
	cfg := skipIfDeadConfig(true)
	cfg.Latency.Enabled = false
	cfg.Unlock.Enabled = false
	cfg.SpeedTest.Enabled = false
	rep := NewRunner(cfg).testSingleNode(context.Background(), deadTestEntry(pHost, pPort))
	if !rep.Alive || rep.TTFBMs != 0 || rep.P95Samples != 0 {
		t.Fatalf("successful connectivity probe must not be treated as dead or latency sampled: %+v", rep)
	}
}

func TestLatencyDisabledSkipFalseStillProbesUnlock(t *testing.T) {
	pHost, pPort, _ := startPoisonProxy(t)
	cfg := skipIfDeadConfig(false)
	cfg.Latency.Enabled = false
	rep := NewRunner(cfg).testSingleNode(context.Background(), deadTestEntry(pHost, pPort))
	if _, ok := rep.Unlocks["netflix"]; !ok {
		t.Fatalf("skip_if_dead=false should continue unlock probes: %+v", rep)
	}
}
