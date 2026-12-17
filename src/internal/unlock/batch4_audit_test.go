package unlock

import (
	"context"
	"net"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func TestBatch4DetectWithRetryCapsFullTimeoutRetries(t *testing.T) {
	var timeoutCalls atomic.Int32
	timeoutDef := PlatformDef{
		ID: "test_timeout",
		Detect: func(ctx context.Context, _ *SharedEnv) Result {
			timeoutCalls.Add(1)
			<-ctx.Done()
			return Result{Status: StatusError, Err: ctx.Err()}
		},
	}
	res := detectWithRetry(context.Background(), timeoutDef, &SharedEnv{}, 30*time.Millisecond, 2)
	if res.Reason != "timeout" {
		t.Fatalf("expected timeout reason, got %+v", res)
	}
	// Initial attempt + 1 full-timeout retry = 2 calls (not 3).
	if got := timeoutCalls.Load(); got != 2 {
		t.Fatalf("full-timeout calls = %d, want 2 (maxTimeoutRetries=1)", got)
	}

	var resetCalls atomic.Int32
	resetDef := PlatformDef{
		ID: "test_reset",
		Detect: func(ctx context.Context, _ *SharedEnv) Result {
			if resetCalls.Add(1) < 3 {
				return Result{Status: StatusError, Err: &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNRESET}}
			}
			return Result{Status: StatusUnlocked}
		},
	}
	resReset := detectWithRetry(context.Background(), resetDef, &SharedEnv{}, 2*time.Second, 2)
	if resReset.Status != StatusUnlocked || resetCalls.Load() != 3 {
		t.Fatalf("fast reset should keep full retries=2 budget: res=%+v calls=%d", resReset, resetCalls.Load())
	}
}
