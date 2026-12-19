package unlock

import (
	"context"
	"errors"
	"net"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/antryx/nodechecker/internal/config"
)

// B5-BUG-15: cancelling the parent during retry backoff must not erase the
// representative failure and evidence from the attempt that actually ran.
func TestB5RetryCancelPreservesFirstFailure(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	firstErr := &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNRESET}
	first := Result{
		Status:   StatusError,
		Reason:   "request_error",
		Evidence: "first attempt evidence",
		Note:     "original note",
		Err:      firstErr,
	}
	var calls atomic.Int32
	firstReturned := make(chan struct{})
	def := PlatformDef{
		ID: "test_retry_cancel",
		Detect: func(context.Context, *SharedEnv) Result {
			if calls.Add(1) == 1 {
				close(firstReturned)
			}
			return first
		},
	}
	go func() {
		<-firstReturned
		// The first backoff is at least 250ms. Cancel while the retry has not
		// started, without requiring a second platform request.
		time.Sleep(50 * time.Millisecond)
		cancel()
	}()

	got := detectWithRetry(ctx, def, &SharedEnv{}, time.Second, 2)
	if got.Status != StatusError || got.Err != firstErr {
		t.Fatalf("parent cancellation replaced the first failure: %+v", got)
	}
	if got.Reason != "request_error" || got.Evidence != first.Evidence {
		t.Fatalf("first diagnostic reason/evidence was overwritten: %+v", got)
	}
	if !strings.Contains(got.Note, first.Note) || !strings.Contains(got.Note, "重试未开始") {
		t.Fatalf("retry cancellation note is missing: %q", got.Note)
	}
	if calls.Load() != 1 {
		t.Fatalf("platform calls=%d, want only the completed first attempt", calls.Load())
	}
}

// B5-BUG-16: the per-attempt cancel must run while a detector panic unwinds.
func TestB5AttemptCancelRunsOnPanic(t *testing.T) {
	var attemptCtx context.Context
	def := PlatformDef{
		ID: "test_panic_cancel",
		Detect: func(ctx context.Context, _ *SharedEnv) Result {
			attemptCtx = ctx
			panic("simulated detector panic")
		},
	}
	got := detectSafely(context.Background(), def, &SharedEnv{}, time.Hour, 0)
	if got.Status != StatusError || got.Err == nil {
		t.Fatalf("panic was not contained as an error: %+v", got)
	}
	if attemptCtx == nil {
		t.Fatal("detector context was not captured")
	}
	select {
	case <-attemptCtx.Done():
		if !errors.Is(attemptCtx.Err(), context.Canceled) {
			t.Fatalf("attempt context ended with %v, want explicit cancellation", attemptCtx.Err())
		}
	case <-time.After(time.Second):
		t.Fatal("attempt context was not canceled during panic unwinding")
	}
}

// B5-BUG-17: direct callers receive the same retry bound as validated config.
func TestB5RetryBoundsAreNormalized(t *testing.T) {
	if got := normalizeUnlockRetries(-1); got != 0 {
		t.Fatalf("negative retries normalized to %d, want 0", got)
	}
	maxInt := int(^uint(0) >> 1)
	if got := normalizeUnlockRetries(maxInt); got != int(config.MaxUnlockRetries) {
		t.Fatalf("max-int retries normalized to %d, want %d", got, config.MaxUnlockRetries)
	}
	if got := normalizeUnlockRetries(int(config.MaxUnlockRetries)); got != int(config.MaxUnlockRetries) {
		t.Fatalf("safe retries changed to %d", got)
	}

	var calls atomic.Int32
	def := PlatformDef{
		ID: "test_retry_bound",
		Detect: func(context.Context, *SharedEnv) Result {
			calls.Add(1)
			return Result{Status: StatusUnlocked}
		},
	}
	got := detectWithRetry(context.Background(), def, &SharedEnv{}, time.Second, maxInt)
	if got.Status != StatusUnlocked || calls.Load() != 1 {
		t.Fatalf("normalized retry bound did not preserve immediate success: %+v calls=%d", got, calls.Load())
	}
}
