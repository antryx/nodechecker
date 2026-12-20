package tester

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/antryx/nodechecker/internal/config"
	"github.com/antryx/nodechecker/internal/unlock"
)

func TestFixedBaselineRandomSpeedURLKeepsFallbackChain(t *testing.T) {
	cfg := config.SpeedTestConfig{
		DownloadURL:    "https://main.test/speed",
		FallbackURLs:   []string{"https://a.test/f1", "https://b.test/f2"},
		RandomSpeedURL: true,
	}
	shuffle := func(n int, swap func(i, j int)) {
		for i := 0; i < n-1; i++ {
			swap(i, i+1)
		}
	}
	got := speedTestURLOrder(cfg, shuffle)
	want := []string{"https://a.test/f1", "https://main.test/speed", "https://b.test/f2"}
	if !slices.Equal(got, want) {
		t.Fatalf("random first source must preserve the remaining original chain: got %v want %v", got, want)
	}
}

func TestFixedBaselineRetryBudgetAndReuseText(t *testing.T) {
	budget := newNodeBudget(time.Second)
	budget.settle(2 * time.Second)
	rep := NodeReport{Alive: true, SpeedFailed: true}
	if !markRetryBudgetTruncated(&rep, budget, "带宽测速", nil, time.Now()) {
		t.Fatal("expected exhausted retry budget to be handled")
	}
	if !rep.Truncated || rep.SpeedFailed {
		t.Fatalf("retry truncation must clear SpeedFailed: %+v", rep)
	}

	if got := retryReuseDetail(NodeReport{}); got != "仅重测带宽；前置阶段未获得可复用结果" {
		t.Fatalf("empty retry must not claim reused stages: %q", got)
	}
	full := NodeReport{TTFBMs: 10, LandingIP: "192.0.2.1", Unlocks: map[string]unlock.Result{"netflix": {}}}
	if got := retryReuseDetail(full); got != "仅重测带宽；复用已获得的延迟、落地、解锁结果" {
		t.Fatalf("unexpected reuse detail: %q", got)
	}
}

func TestFixedBaselineColdProbeParentCancelIsCancelled(t *testing.T) {
	target, _ := newBudgetTarget(t)
	pHost, pPort := startLocalHTTPProxy(t)
	cfg := budgetTestConfig(target)
	cfg.Network.NodeTimeoutSec = 0
	cfg.Latency.ProbeURL = target.URL + "/down"
	cfg.Latency.FallbackProbeURL = target.URL + "/down"
	cfg.SpeedTest.Enabled = false
	cfg.Unlock.Enabled = false

	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(50*time.Millisecond, cancel)
	rep := NewRunner(cfg).testSingleNode(ctx, budgetTestEntry("冷探取消", pHost, pPort))
	if rep.FailureKind != "cancelled" || rep.ErrorMsg != "任务已取消" {
		t.Fatalf("in-flight parent cancellation became a failure: %+v", rep)
	}
	if rep.Retried || rep.Attempts != 1 {
		t.Fatalf("cancelled probe must not be retried as a dead node: %+v", rep)
	}
}
