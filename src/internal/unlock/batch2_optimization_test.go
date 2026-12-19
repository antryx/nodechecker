package unlock

import (
	"context"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestDoRequestReadHeadersTruncated(t *testing.T) {
	tr := newRoutedTLSTransport(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/exact":
			_, _ = io.WriteString(w, strings.Repeat("a", 128))
		case "/over":
			_, _ = io.WriteString(w, strings.Repeat("b", 129))
		}
	}))
	cli := &http.Client{Transport: tr}

	code, _, body, _, trunc, err := doRequestReadHeadersTruncated(context.Background(), cli, http.MethodGet, "https://example.test/exact", nil, nil, 128)
	if err != nil || code != http.StatusOK || trunc || len(body) != 128 {
		t.Fatalf("exact got code=%d len=%d trunc=%v err=%v", code, len(body), trunc, err)
	}

	code, _, body, _, trunc, err = doRequestReadHeadersTruncated(context.Background(), cli, http.MethodGet, "https://example.test/over", nil, nil, 128)
	if err != nil || code != http.StatusOK || !trunc || len(body) != 128 {
		t.Fatalf("over got code=%d len=%d trunc=%v err=%v", code, len(body), trunc, err)
	}
}

func TestDetectClaudeWebWithTraceRunsInParallelAndReportsTruncated(t *testing.T) {
	t.Run("parallel_trace_and_login", func(t *testing.T) {
		loginArrived := make(chan struct{})
		tr := newRoutedTLSTransport(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/cdn-cgi/trace":
				// 若串行先拉 trace 再拉 /login，此处会直接死锁超时。
				select {
				case <-loginArrived:
				case <-r.Context().Done():
					w.WriteHeader(http.StatusRequestTimeout)
					return
				}
				_, _ = io.WriteString(w, "loc=US\n")
			case "/login":
				close(loginArrived)
				w.Header().Set("Content-Type", "text/html")
				_, _ = io.WriteString(w, "<title>Claude</title><form>Sign in</form>")
			}
		}))

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		res, traceLoc := detectClaudeWebWithTrace(ctx, &SharedEnv{BaseTransport: tr})
		if res.Status != StatusUnlocked || traceLoc != "US" {
			t.Fatalf("got res=%+v traceLoc=%q, want unlocked / US", res, traceLoc)
		}
	})

	t.Run("truncated_login_without_markers", func(t *testing.T) {
		bigFiller := strings.Repeat("x", 2*1024*1024+128)
		tr := newRoutedTLSTransport(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/cdn-cgi/trace" {
				_, _ = io.WriteString(w, "loc=US\n")
				return
			}
			w.Header().Set("Content-Type", "text/html")
			_, _ = io.WriteString(w, bigFiller)
		}))
		res, _ := detectClaudeWebWithTrace(context.Background(), &SharedEnv{BaseTransport: tr})
		if res.Status != StatusError || res.Reason != "truncated" {
			t.Fatalf("got %+v, want error/truncated", res)
		}
	})
}

func TestEvaluateGeminiPagesCrossCheckRunsInParallel(t *testing.T) {
	googleArrived := make(chan struct{})
	tr := newRoutedTLSTransport(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Host {
		case "chatgpt.com":
			// 若 getChatGPTTrace 与 getGoogleCountryEvidence 串行执行，此处会超时。
			select {
			case <-googleArrived:
			case <-r.Context().Done():
				w.WriteHeader(http.StatusRequestTimeout)
				return
			}
			_, _ = io.WriteString(w, "loc=US\n")
		case "policies.google.com":
			close(googleArrived)
			_, _ = io.WriteString(w, `1,2,200,"USA"`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))

	app := geminiPageOutcome{
		result: Result{Status: StatusUnlocked, Reason: "parsed"},
		alt:    geminiRegionMatches{first: "USA", matches: 1, distinct: 1, codes: []string{"USA"}},
	}
	root := geminiPageOutcome{
		result: Result{Status: StatusError, Reason: "no_region"},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	got := evaluateGeminiPages(ctx, &SharedEnv{BaseTransport: tr, LandingCountry: "DE"}, app, root)
	if !strings.Contains(got.Evidence, "cf=US") || !strings.Contains(got.Evidence, "gpol=US") {
		t.Fatalf("expected parallel cross-check evidence gpol=US & cf=US, got %+v", got)
	}
}

func TestDetectClaudeBootstrapGraceWindow(t *testing.T) {
	t.Run("slow_bootstrap_cut_by_grace", func(t *testing.T) {
		var bootCanceled atomic.Bool
		tr := newRoutedTLSTransport(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/cdn-cgi/trace":
				_, _ = io.WriteString(w, "loc=US\n")
			case "/login":
				w.Header().Set("cf-mitigated", "challenge")
				w.WriteHeader(http.StatusForbidden)
			case "/v1/models":
				w.WriteHeader(http.StatusUnauthorized)
			case "/api/bootstrap":
				select {
				case <-r.Context().Done():
					bootCanceled.Store(true)
				case <-time.After(4 * time.Second):
				}
			}
		}))
		start := time.Now()
		got := detectClaude(context.Background(), &SharedEnv{BaseTransport: tr, LandingCountry: "US"})
		elapsed := time.Since(start)
		if got.Status != StatusUnlocked {
			t.Fatalf("got %+v, want unlocked", got)
		}
		if elapsed > 2800*time.Millisecond {
			t.Fatalf("bootstrap grace window did not cut slow bootstrap: elapsed=%v", elapsed)
		}
		deadline := time.Now().Add(500 * time.Millisecond)
		for !bootCanceled.Load() && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		if !bootCanceled.Load() {
			t.Fatal("expected slow bootstrap request to be canceled")
		}
	})

	t.Run("blocked_bootstrap_short_circuits_slow_api", func(t *testing.T) {
		tr := newRoutedTLSTransport(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/cdn-cgi/trace":
				_, _ = io.WriteString(w, "loc=US\n")
			case "/login":
				w.Header().Set("cf-mitigated", "challenge")
				w.WriteHeader(http.StatusForbidden)
			case "/api/bootstrap":
				w.WriteHeader(http.StatusForbidden)
				_, _ = io.WriteString(w, `{"type":"error","error":{"type":"permission_error","details":{"error_code":"region_unavailable"}}}`)
			case "/v1/models":
				select {
				case <-r.Context().Done():
				case <-time.After(4 * time.Second):
				}
			}
		}))
		start := time.Now()
		got := detectClaude(context.Background(), &SharedEnv{BaseTransport: tr, LandingCountry: "US"})
		elapsed := time.Since(start)
		if got.Status != StatusLocked || got.Reason != "bootstrap_region_blocked" {
			t.Fatalf("got %+v, want locked/bootstrap_region_blocked", got)
		}
		if elapsed > 1500*time.Millisecond {
			t.Fatalf("blocked bootstrap did not short-circuit slow api: elapsed=%v", elapsed)
		}
	})
}

func TestDetectDisneyWebGraceWindow(t *testing.T) {
	var webCanceled atomic.Bool
	webCancelObserved := make(chan struct{}, 1)
	tr := newRoutedTLSTransport(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Host {
		case "www.disneyplus.com":
			select {
			case <-r.Context().Done():
				webCanceled.Store(true)
				webCancelObserved <- struct{}{}
			case <-time.After(4 * time.Second):
			}
		case "disney.api.edge.bamgrid.com":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"errors":[{"message":"forbidden-location","extensions":{"code":"forbidden-location"}}]}`)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	start := time.Now()
	got := detectDisney(context.Background(), &SharedEnv{BaseTransport: tr, LandingCountry: "DE"})
	elapsed := time.Since(start)
	if got.Status != StatusLocked || got.Reason != "forbidden_location" {
		t.Fatalf("got %+v, want locked/forbidden_location", got)
	}
	if elapsed > 2800*time.Millisecond {
		t.Fatalf("disney web grace window did not cut slow web page: elapsed=%v", elapsed)
	}
	// The client may receive cancellation before the server handler is
	// scheduled to observe it. Wait for that observation instead of assuming
	// the two goroutines complete in a deterministic order.
	select {
	case <-webCancelObserved:
		if !webCanceled.Load() {
			t.Fatal("Disney web cancellation notification was not backed by the observed flag")
		}
	case <-time.After(time.Second):
		t.Fatal("expected slow disney web request to be canceled")
	}
}
