package unlock

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

func TestFirstStageResultOutcomes(t *testing.T) {
	for _, tc := range []struct {
		result  Result
		outcome string
		cell    string
	}{
		{Result{}, "unknown", "-"},
		{Result{Status: StatusError, Err: fmt.Errorf("HTTP 429")}, "unknown", "-"},
		{Result{Status: StatusError, Err: fmt.Errorf("wrapped: %w", context.DeadlineExceeded)}, "network_error", "-"},
		{Result{Status: StatusSkipped, Err: context.Canceled}, "skipped", "-"},
		{Result{Status: StatusLocked}, "restricted", "×"},
		{Result{Status: StatusUnlocked}, "unlocked", "√"},
		{Result{RawValue: "原生 IP"}, "observed", "原生 IP"},
		{Result{RawValue: "未知"}, "unknown", "未知"},
		{Result{RawValue: "未核全"}, "unknown", "未核全"},
		{Result{RawValue: "无"}, "observed", "无"},
		{Result{RawValue: "85%"}, "observed", "85%"},
	} {
		if got := tc.result.Outcome(); got != tc.outcome {
			t.Errorf("%+v outcome=%s want %s", tc.result, got, tc.outcome)
		}
		if got := tc.result.FormatCellWithRegion(false); got != tc.cell {
			t.Errorf("%+v cell=%s want %s", tc.result, got, tc.cell)
		}
	}
}

func TestFirstStageChatGPTWebCookieResponseUsesServiceRegion(t *testing.T) {
	for _, tc := range []struct {
		body string
		want Status
	}{
		{`{"cookie_consent_required":false}`, StatusUnlocked},
		{`{"cookie_consent_required":true}`, StatusUnlocked},
		{`{}`, StatusError},
	} {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.Contains(r.URL.Path, "cdn-cgi/trace") {
				io.WriteString(w, "loc=JP\n")
			} else {
				io.WriteString(w, tc.body)
			}
		}))
		tr := srv.Client().Transport.(*http.Transport).Clone()
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
		tr.DialContext = redirectToLocalServer(srv)
		got := detectChatGPTWeb(context.Background(), &SharedEnv{BaseTransport: tr})
		tr.CloseIdleConnections()
		srv.Close()
		if got.Status != tc.want {
			t.Errorf("%s: %+v", tc.body, got)
		}
		if tc.want == StatusUnlocked && (got.Region != "JP" || got.RegionSource != "chatgpt_trace") {
			t.Errorf("missing trace provenance: %+v", got)
		}
	}
}

func TestFirstStageChatGPTRegionConflict(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.URL.Path, "cdn-cgi/trace") {
			io.WriteString(w, "loc=JP\n")
		} else {
			io.WriteString(w, `{"country":"US"}`)
		}
	}))
	defer srv.Close()
	tr := srv.Client().Transport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} // Test server handles multiple simulated hostnames.
	tr.DialContext = redirectToLocalServer(srv)
	defer tr.CloseIdleConnections()
	got := detectChatGPTWeb(context.Background(), &SharedEnv{BaseTransport: tr})
	if got.Status != StatusError || got.Err == nil || !strings.Contains(got.Err.Error(), "不一致") {
		t.Fatalf("conflict must be unknown: %+v", got)
	}
}

func TestFirstStageChatGPTSharedTraceRetriesAfterFailure(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		io.WriteString(w, "loc=JP\n")
	}))
	defer srv.Close()
	tr := srv.Client().Transport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} // Test server handles multiple simulated hostnames.
	tr.DialContext = redirectToLocalServer(srv)
	defer tr.CloseIdleConnections()
	env := &SharedEnv{BaseTransport: tr}
	if got, err := env.getChatGPTTrace(context.Background()); got != "" || err == nil {
		t.Fatalf("failed first request returned %q, err=%v", got, err)
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if got, err := env.getChatGPTTrace(context.Background()); got != "JP" || err != nil {
				t.Errorf("got %q, err=%v", got, err)
			}
		}()
	}
	wg.Wait()
	if got := calls.Load(); got != 2 {
		t.Fatalf("requests=%d, want 2", got)
	}
}

func TestFirstStageCanceledPlatformIsSkipped(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	results := RunAllTraced(ctx, &SharedEnv{}, []string{"netflix"}, 1, 1, 0, nil)
	got, ok := results["netflix"]
	if !ok || (got.Outcome() != "skipped" && !errors.Is(got.Err, context.Canceled)) {
		t.Fatalf("unexpected canceled result: %+v", results)
	}
}

func redirectToLocalServer(srv *httptest.Server) func(context.Context, string, string) (net.Conn, error) {
	return func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", srv.Listener.Addr().String())
	}
}
