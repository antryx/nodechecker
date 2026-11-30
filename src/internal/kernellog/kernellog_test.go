package kernellog

import (
	"sync"
	"testing"
	"time"
)

func TestCaptureStopIsFastIdempotentAndNilSafe(t *testing.T) {
	stop := Capture(nil, 2)
	done := make(chan struct{})
	go func() {
		defer close(done)
		var wg sync.WaitGroup
		for i := 0; i < 5; i++ {
			wg.Add(1)
			go func() { defer wg.Done(); stop() }()
		}
		wg.Wait()
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("capture stop blocked")
	}
}
