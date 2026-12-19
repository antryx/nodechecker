package tester

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/antryx/nodechecker/internal/proxyclient"
)

func TestDownloadHeaderTimeoutAndAttemptDeadlineAreDistinct(t *testing.T) {
	newHangingServer := func(t *testing.T) *httptest.Server {
		t.Helper()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-r.Context().Done():
			case <-time.After(3 * time.Second):
			}
		}))
		t.Cleanup(srv.Close)
		return srv
	}

	t.Run("header timer cancels before the attempt deadline", func(t *testing.T) {
		srv := newHangingServer(t)
		pc := &proxyclient.Client{Transport: &http.Transport{}}
		defer pc.Transport.CloseIdleConnections()
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		start := time.Now()
		res := (&Runner{}).tryDownloadStreamsDetailed(ctx, pc, srv.URL, 1024, 1, 1500*time.Millisecond, 150*time.Millisecond)
		if res.ok {
			t.Fatalf("hanging response unexpectedly succeeded: %+v", res)
		}
		if ctx.Err() != nil {
			t.Fatalf("header timer test was actually cut by the parent attempt deadline: %v", ctx.Err())
		}
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("header timer did not cancel promptly: %v", elapsed)
		}
	})

	t.Run("attempt deadline cancels before the header timer", func(t *testing.T) {
		srv := newHangingServer(t)
		pc := &proxyclient.Client{Transport: &http.Transport{}}
		defer pc.Transport.CloseIdleConnections()
		ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
		defer cancel()
		start := time.Now()
		res := (&Runner{}).tryDownloadStreamsDetailed(ctx, pc, srv.URL, 1024, 1, 1500*time.Millisecond, 1500*time.Millisecond)
		if res.ok {
			t.Fatalf("hung response unexpectedly succeeded: %+v", res)
		}
		if ctx.Err() == nil {
			t.Fatal("attempt deadline case did not observe its parent deadline")
		}
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Fatalf("attempt deadline did not cancel promptly: %v", elapsed)
		}
	})
}
