package main

import (
	"bytes"
	"io"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/antryx/nodechecker/internal/tester"
)

func TestPrintRunSummaryBatch1(t *testing.T) {
	capture := func(fn func()) string {
		old := os.Stdout
		r, w, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		os.Stdout = w
		defer func() { os.Stdout = old }()
		fn()
		_ = w.Close()
		var buf bytes.Buffer
		_, _ = io.Copy(&buf, r)
		_ = r.Close()
		return buf.String()
	}

	reports := []tester.NodeReport{
		{Alive: true, BandwidthMBps: 0, SpeedFailed: true},
		{Alive: false, FailureKind: "cancelled"},
		{Alive: false, FailureKind: "timeout"},
	}

	outNoSpeed := capture(func() {
		printRunSummaryWithOptions(reports, 2*time.Second, false)
	})
	if !strings.Contains(outNoSpeed, "未测速") || !strings.Contains(outNoSpeed, "不可达 1") || !strings.Contains(outNoSpeed, "已取消 1") {
		t.Fatalf("unexpected no-speed summary: %q", outNoSpeed)
	}
	if strings.Contains(outNoSpeed, "零带宽") || strings.Contains(outNoSpeed, "测速失败") {
		t.Fatalf("no-speed summary must not mention bandwidth results: %q", outNoSpeed)
	}

	// 这些数值不是充分必要条件的死亡哨兵：存活零带宽与正带宽 TTFB=0
	// 都必须保留，汇总也要单独计数零带宽存活行。
	reports = []tester.NodeReport{
		{Alive: true, BandwidthMBps: 0, SpeedFailed: true, TTFBMs: 601, P95Samples: 1},
		{Alive: true, BandwidthMBps: 3.75, TTFBMs: 0, P95Samples: 30},
		{Alive: false, FailureKind: "timeout"},
	}
	outSpeed := capture(func() {
		printRunSummaryWithOptions(reports, 2*time.Second, true)
	})
	if !strings.Contains(outSpeed, "存活 2（带宽>0 1，零带宽 1，测速失败 1）") || !strings.Contains(outSpeed, "不可达 1") {
		t.Fatalf("summary conflated sentinel values with liveness: %q", outSpeed)
	}
}
