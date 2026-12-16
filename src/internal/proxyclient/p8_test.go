package proxyclient

import (
	"context"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/juju/ratelimit"
)

func TestP8CountingConnRateLimitWaitHonorsThrottleCtx(t *testing.T) {
	clientEnd, serverEnd := net.Pipe()
	defer clientEnd.Close()
	defer serverEnd.Close()

	// Drain initial burst and make the next Take wait ~100 seconds at 1 byte/sec.
	bucket := ratelimit.NewBucketWithRate(1, 10)
	bucket.TakeAvailable(10)

	var counter atomic.Uint64
	cli := &Client{
		ctx:    context.Background(),
		bucket: bucket,
	}
	reqCtx, cancel := context.WithCancel(context.Background())
	cli.SetThrottleContext(true, reqCtx)

	cc := &countingConn{
		Conn:        clientEnd,
		ctx:         cli.ctx,
		readCounter: &counter,
		bucket:      bucket,
		throttle:    &cli.throttle,
	}

	go func() {
		_, _ = serverEnd.Write(make([]byte, 100))
	}()

	time.AfterFunc(80*time.Millisecond, cancel)

	start := time.Now()
	buf := make([]byte, 100)
	_, err := cc.Read(buf)
	elapsed := time.Since(start)
	if err != context.Canceled {
		t.Fatalf("expected context.Canceled from rate-limit wait, got %v", err)
	}
	if elapsed > 2*time.Second {
		t.Fatalf("expected rate-limit wait to unblock promptly, took %v", elapsed)
	}
}
