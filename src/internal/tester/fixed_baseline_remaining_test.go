package tester

import (
	"context"
	"testing"
	"time"

	"github.com/antryx/nodechecker/internal/unlock"
)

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
	full := NodeReport{TTFBMs: 10, LandingIP: "192.0.2.1", Unlocks: map[string]unlock.Result{"ip_native": {}}}
	if got := retryReuseDetail(full); got != "仅重测带宽；复用已获得的延迟、落地、情报结果" {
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
