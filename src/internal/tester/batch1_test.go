package tester

import (
	"context"
	"math"
	"testing"

	"github.com/antryx/nodechecker/internal/config"
	"github.com/antryx/nodechecker/internal/parser"
)

func TestBatch1OverflowAndBudgetGuards(t *testing.T) {
	// BUG-04: huge concurrent must not overflow probeWorkers or computeSpeedPipeCap.
	cfg := config.DefaultConfig()
	cfg.Network.Concurrent = math.MaxInt / 2
	cfg.Network.SpeedConcurrent = 4
	if got := computeSpeedPipeCap(cfg); got != 0 {
		t.Fatalf("computeSpeedPipeCap(MaxInt/2, 4) = %d, want 0", got)
	}

	// CON-06: speed_concurrent > concurrent must not return a bogus pipe cap.
	cfg = config.DefaultConfig()
	cfg.Network.Concurrent = 4
	cfg.Network.SpeedConcurrent = 6
	if got := computeSpeedPipeCap(cfg); got != 0 {
		t.Fatalf("computeSpeedPipeCap(4, 6) = %d, want 0", got)
	}

	// BUG-03: pre-canceled context marks rows cancelled instead of hanging.
	cfg = config.DefaultConfig()
	cfg.Network.Concurrent = 4
	cfg.Network.NodeTimeoutSec = config.MaxNodeTimeoutSec + 100
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	runner := NewRunner(cfg)
	reports := runner.RunAll(ctx, []parser.NodeEntry{{Index: 1, Name: "N1", Source: "s"}}, nil)
	if len(reports) != 1 || reports[0].FailureKind != "cancelled" {
		t.Fatalf("expected 1 cancelled report, got %+v", reports)
	}
}
