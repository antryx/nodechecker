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
		{Alive: true, BandwidthMBps: 0},
		{Alive: false, FailureKind: "cancelled"},
		{Alive: false, FailureKind: "timeout"},
	}

	outNoSpeed := capture(func() {
		printRunSummaryWithOptions(reports, 2*time.Second, false)
	})
	if !strings.Contains(outNoSpeed, "未测速") || !strings.Contains(outNoSpeed, "不可达 1") || !strings.Contains(outNoSpeed, "已取消 1") {
		t.Fatalf("unexpected no-speed summary: %q", outNoSpeed)
	}
	if strings.Contains(outNoSpeed, "零带宽") {
		t.Fatalf("no-speed summary must not mention zero-bandwidth: %q", outNoSpeed)
	}
}
