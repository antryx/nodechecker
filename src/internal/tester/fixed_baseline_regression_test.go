package tester

import (
	"context"
	"crypto/tls"
	"fmt"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/antryx/nodechecker/internal/config"
	"github.com/antryx/nodechecker/internal/proxyclient"
	"github.com/antryx/nodechecker/internal/unlock"
)

func TestFixedBaselineUser05TimeoutMSOverflowDoesNotFailHealthyProbe(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer srv.Close()
	cfg := config.DefaultConfig()
	cfg.Latency.ProbeURL = srv.URL
	cfg.Latency.FallbackProbeURL = srv.URL
	cfg.Latency.PingCount = 1
	cfg.Latency.TimeoutMS = int(^uint(0) >> 1)
	pc := &proxyclient.Client{Transport: &http.Transport{}}
	defer pc.Transport.CloseIdleConnections()
	rep := NodeReport{}
	(&Runner{cfg: cfg}).measureLatencySuite(context.Background(), pc, &rep)
	if !rep.Alive {
		t.Fatalf("MaxInt timeout_ms overflowed and failed a healthy local probe: %+v", rep)
	}
}

func TestFixedBaselineUser06HugePingCountDoesNotPanic(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Latency.PingCount = int(^uint(0) >> 1)
	cfg.Latency.TimeoutMS = 100
	transport := &http.Transport{}
	defer transport.CloseIdleConnections()
	var recovered any
	var rep NodeReport
	func() {
		defer func() { recovered = recover() }()
		(&Runner{cfg: cfg}).sampleKeepAliveRTT(context.Background(), &http.Client{Transport: transport}, "http://127.0.0.1:1", &rep)
	}()
	if recovered != nil {
		t.Fatalf("huge ping_count caused panic: %v", recovered)
	}
	if rep.P95Samples > config.MaxLatencyPingCount {
		t.Fatalf("sample count exceeds hard limit: %d", rep.P95Samples)
	}
}

func TestFixedBaselineUser07MaxFloatSpeedLimitDoesNotPanic(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.SpeedTest.TotalSpeedLimitMBps = math.MaxFloat64
	var recovered any
	func() {
		defer func() { recovered = recover() }()
		_ = NewRunner(cfg)
	}()
	if recovered != nil {
		t.Fatalf("MaxFloat64 speed limit caused panic: %v", recovered)
	}
}

func TestFixedBaselineUser08InvalidCountryCodeIsRejected(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host == "cp.cloudflare.com" {
			_, _ = fmt.Fprint(w, "ip=203.0.113.9\nloc=ZZ\n")
			return
		}
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", srv.Listener.Addr().String())
		},
	}
	defer tr.CloseIdleConnections()
	_, country := (&Runner{cfg: config.DefaultConfig()}).detectLandingGeo(context.Background(), &proxyclient.Client{Transport: tr})
	if country == "ZZ" || country != "" {
		t.Fatalf("invalid ISO-2 loc=ZZ was accepted: country=%q", country)
	}
}

func TestFixedBaselineUser09BudgetCutTimeoutBecomesSkipped(t *testing.T) {
	unlocks := map[string]unlock.Result{
		"budget_cut": {
			PlatformID: "budget_cut",
			Status:     unlock.StatusError,
			Reason:     "timeout",
			Err:        context.DeadlineExceeded,
		},
	}
	cutUnlockResults(unlocks)
	got := unlocks["budget_cut"]
	if got.Status != unlock.StatusSkipped || got.Note != nodeBudgetCutNote {
		t.Fatalf("parent budget expiry remained a platform timeout: %+v", got)
	}
}
