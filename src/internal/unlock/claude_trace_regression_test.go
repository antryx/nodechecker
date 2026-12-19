package unlock

import (
	"context"
	"net/http"
	"testing"
	"time"
)

func TestB5ClaudeSlowTraceDoesNotDelayDecisiveLogin(t *testing.T) {
	traceStarted := make(chan struct{}, 1)
	tr := newRoutedTLSTransport(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/cdn-cgi/trace":
			traceStarted <- struct{}{}
			<-r.Context().Done()
		case "/login":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<title>Claude</title><form>Sign in</form>`))
		}
	}))

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	start := time.Now()
	res, traceLoc := detectClaudeWebWithTrace(ctx, &SharedEnv{BaseTransport: tr})
	if res.Status != StatusUnlocked || traceLoc != "" {
		t.Fatalf("login verdict should not depend on slow trace: res=%+v trace=%q", res, traceLoc)
	}
	if elapsed := time.Since(start); elapsed > 1200*time.Millisecond {
		t.Fatalf("slow trace consumed the attempt budget: elapsed=%v", elapsed)
	}
	select {
	case <-traceStarted:
	default:
		t.Fatal("trace request was not started")
	}
}
