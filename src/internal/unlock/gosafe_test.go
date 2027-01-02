package unlock

import (
	"context"
	"net/http"
	"sync/atomic"
	"testing"
	"time"
)

// TestGoSafeRecoversPanic 普通子任务 panic 后进程应继续存活。
func TestGoSafeRecoversPanic(t *testing.T) {
	done := make(chan struct{})
	goSafe(func() {
		defer close(done)
		panic("解析器 nil map 写入")
	})
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("timeout waiting for panicking task to finish")
	}
}

type panicRoundTripper struct{ calls atomic.Int32 }

func (p *panicRoundTripper) RoundTrip(*http.Request) (*http.Response, error) {
	p.calls.Add(1)
	panic("simulated remote transport panic")
}

func TestWHOISPanicReleasesWaitersAndEvictsCache(t *testing.T) {
	ip := "198.51.100.245"
	key := whoisCacheKey(ip)
	ripeWHOISCache.Delete(key)
	t.Cleanup(func() { ripeWHOISCache.Delete(key) })
	tr := &panicRoundTripper{}
	cli := &http.Client{Transport: tr}
	for i := 0; i < 2; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		country, netname, descr := cachedQueryRIPEStatWHOIS(ctx, context.Background(), cli, ip)
		err := ctx.Err()
		cancel()
		if err != nil || country != "" || netname != "" || descr != "" {
			t.Fatalf("panic did not return unknown promptly: %q %q %q %v", country, netname, descr, err)
		}
	}
	if tr.calls.Load() != 2 {
		t.Fatalf("panic result was cached: calls=%d", tr.calls.Load())
	}
}
