package tester

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/antryx/nodechecker/internal/config"
	"github.com/antryx/nodechecker/internal/parser"
	"github.com/antryx/nodechecker/internal/proxyclient"
	"github.com/antryx/nodechecker/internal/unlock"
)

func TestB3ProbeColdConnectTargetHTTPBlockStatus(t *testing.T) {
	// 任意非 2xx 响应都证明已经到达 HTTP 层；它们不能作为可用延迟样本，
	// 但也不能仅因此跳过独立的落地/解锁/测速证据阶段。
	for _, tc := range []struct {
		code int
		want bool
	}{
		{http.StatusForbidden, true},
		{http.StatusNotFound, true},
		{http.StatusTooManyRequests, true},
		{http.StatusServiceUnavailable, true},
		{http.StatusProxyAuthRequired, true},
		{http.StatusInternalServerError, true},
		{http.StatusBadGateway, true},
		{http.StatusGatewayTimeout, true},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(tc.code)
		}))
		cfg := config.DefaultConfig()
		cfg.Latency.ProbeURL = srv.URL
		cfg.Latency.FallbackProbeURL = srv.URL
		cfg.Latency.TimeoutMS = 1000
		pc := &proxyclient.Client{Transport: &http.Transport{}}
		var rep NodeReport
		_, _, ok, proven := (&Runner{cfg: cfg}).probeColdConnect(context.Background(), pc, &rep)
		pc.Transport.CloseIdleConnections()
		srv.Close()
		if ok || proven != tc.want {
			t.Fatalf("status=%d got ok=%v proven=%v, want false/%v", tc.code, ok, proven, tc.want)
		}
	}
}

func TestB3ProbeColdConnectNoHTTPResponseDoesNotProveTunnel(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Latency.ProbeURL = "http://127.0.0.1:1/unreachable"
	cfg.Latency.FallbackProbeURL = cfg.Latency.ProbeURL
	cfg.Latency.TimeoutMS = 200
	pc := &proxyclient.Client{Transport: &http.Transport{}}
	defer pc.Transport.CloseIdleConnections()
	var rep NodeReport
	_, _, ok, proven := (&Runner{cfg: cfg}).probeColdConnect(context.Background(), pc, &rep)
	if ok || proven {
		t.Fatalf("connection failure must not prove an HTTP tunnel: ok=%v proven=%v rep=%+v", ok, proven, rep)
	}
}

func TestB3Probe403StillRunsSpeedAndRecoversAlive(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/probe" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(bytes.Repeat([]byte("A"), 256*1024))
	}))
	defer target.Close()
	targetAddr := strings.TrimPrefix(target.URL, "http://")

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodConnect {
				if r.Host != targetAddr {
					w.WriteHeader(http.StatusBadGateway)
					return
				}
				destConn, dialErr := net.Dial("tcp", r.Host)
				if dialErr != nil {
					w.WriteHeader(http.StatusServiceUnavailable)
					return
				}
				hj, ok := w.(http.Hijacker)
				if !ok {
					_ = destConn.Close()
					return
				}
				clientConn, _, hjErr := hj.Hijack()
				if hjErr != nil {
					_ = destConn.Close()
					return
				}
				_, _ = clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
				go func() {
					defer destConn.Close()
					defer clientConn.Close()
					_, _ = io.Copy(destConn, clientConn)
				}()
				defer destConn.Close()
				defer clientConn.Close()
				_, _ = io.Copy(clientConn, destConn)
				return
			}
			if r.URL.Host != targetAddr {
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			outReq, reqErr := http.NewRequestWithContext(r.Context(), r.Method, r.URL.String(), r.Body)
			if reqErr != nil {
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			resp, doErr := http.DefaultTransport.RoundTrip(outReq)
			if doErr != nil {
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			defer resp.Body.Close()
			for k, vs := range resp.Header {
				for _, v := range vs {
					w.Header().Add(k, v)
				}
			}
			w.WriteHeader(resp.StatusCode)
			_, _ = io.Copy(w, resp.Body)
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	port := ln.Addr().(*net.TCPAddr).Port
	cfg := config.DefaultConfig()
	cfg.Latency.Enabled = true
	cfg.Latency.ProbeURL = target.URL + "/probe"
	cfg.Latency.FallbackProbeURL = target.URL + "/probe"
	cfg.Latency.TimeoutMS = 1000
	cfg.SpeedTest.Enabled = true
	cfg.SpeedTest.SkipIfDead = true
	cfg.SpeedTest.DownloadURL = target.URL + "/speed"
	cfg.SpeedTest.FallbackURLs = nil
	cfg.SpeedTest.DownloadMB = 1
	cfg.SpeedTest.TimeoutSec = 5
	cfg.SpeedTest.Streams = 1
	cfg.Unlock.Enabled = false
	cfg.Advanced.Retry.Enabled = false

	entry := parser.NodeEntry{
		Index: 1, Name: "403-probe", Type: "http", Server: "127.0.0.1:" + strconv.Itoa(port),
		RawConfig: map[string]any{"name": "403-probe", "type": "http", "server": "127.0.0.1", "port": port},
	}
	rep := NewRunner(cfg).testSingleNode(context.Background(), entry)
	if !rep.Alive || rep.BandwidthMBps <= 0 {
		t.Fatalf("expected 403 probe with working speed target to recover Alive=true, got %+v", rep)
	}
}

func TestB3ProbeHTTPOnceTimedChecksBodyCopyError(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, 4096)
		_, _ = conn.Read(buf)
		_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: keep-alive\r\n\r\npartial"))
		time.Sleep(800 * time.Millisecond)
	}()

	cli := &http.Client{Transport: &http.Transport{}}
	defer cli.CloseIdleConnections()
	out := probeHTTPOnceTimed(context.Background(), cli, "http://"+ln.Addr().String()+"/hang", 200*time.Millisecond, true)
	if out.OK {
		t.Fatalf("expected truncated/hanging body read to fail, got %+v", out)
	}
}

func TestB3SpeedHeaderTimerStopsOnHeaders(t *testing.T) {
	payload := bytes.Repeat([]byte("B"), 128*1024)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		if fl, ok := w.(http.Flusher); ok {
			fl.Flush()
		}
		time.Sleep(450 * time.Millisecond)
		_, _ = w.Write(payload)
	}))
	defer srv.Close()

	pc := &proxyclient.Client{Transport: &http.Transport{}}
	defer pc.Transport.CloseIdleConnections()
	res := (&Runner{}).tryDownloadStreamsDetailed(context.Background(), pc, srv.URL, int64(len(payload)), 1, 2*time.Second, 200*time.Millisecond)
	if !res.ok || res.mbps <= 0 {
		t.Fatalf("headerTimer must stop after headers arrive; got %+v", res)
	}
}

func TestB3SpeedPeekBoundedByPerStreamBytes(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		if fl, ok := w.(http.Flusher); ok {
			fl.Flush()
		}
		_, _ = w.Write(bytes.Repeat([]byte("X"), 100))
		if fl, ok := w.(http.Flusher); ok {
			fl.Flush()
		}
		select {
		case <-r.Context().Done():
		case <-time.After(3 * time.Second):
		}
	}))
	defer srv.Close()

	pc := &proxyclient.Client{Transport: &http.Transport{}}
	defer pc.Transport.CloseIdleConnections()
	start := time.Now()
	res := (&Runner{}).tryDownloadStreamsDetailed(context.Background(), pc, srv.URL, 100, 1, 2*time.Second, 500*time.Millisecond)
	elapsed := time.Since(start)
	if res.ok {
		t.Fatalf("100 bytes (< minUsefulBytes) must return ok=false, got %+v", res)
	}
	if elapsed > 1200*time.Millisecond {
		t.Fatalf("Peek(512) blocked beyond perStreamBytes=100: elapsed=%v", elapsed)
	}
}

func TestB3SpeedMultiStreamRejectedTrafficDoesNotPolluteThroughput(t *testing.T) {
	var hits atomic.Int32
	htmlJunk := append([]byte("<!DOCTYPE html><html>"), bytes.Repeat([]byte("J"), 1024*1024)...)
	goodBody := bytes.Repeat([]byte("G"), 64*1024)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits.Add(1) == 1 {
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(htmlJunk)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(goodBody)
		if fl, ok := w.(http.Flusher); ok {
			fl.Flush()
		}
		time.Sleep(150 * time.Millisecond)
	}))
	defer srv.Close()

	pc := &proxyclient.Client{Transport: &http.Transport{}}
	defer pc.Transport.CloseIdleConnections()
	res := (&Runner{}).tryDownloadStreamsDetailed(context.Background(), pc, srv.URL, 2*1024*1024, 2, 3*time.Second, 1*time.Second)
	if !res.ok {
		t.Fatalf("expected healthy second stream to succeed, got %+v", res)
	}
	// If the 1MB HTML stream polluted wire bytes, throughput over 150ms would be > 6 MB/s.
	if res.mbps > 2.0 {
		t.Fatalf("rejected HTML stream polluted throughput: %+v", res)
	}
}

func TestB3SpeedFallbackFairReserveMultiURL(t *testing.T) {
	var hit4 atomic.Bool
	payload := bytes.Repeat([]byte("F"), 256*1024)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/4" {
			hit4.Store(true)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(payload)
			return
		}
		w.WriteHeader(http.StatusOK)
		if fl, ok := w.(http.Flusher); ok {
			fl.Flush()
		}
		select {
		case <-r.Context().Done():
		case <-time.After(15 * time.Second):
		}
	}))
	defer srv.Close()

	cfg := config.DefaultConfig()
	cfg.SpeedTest.DownloadURL = srv.URL + "/1"
	cfg.SpeedTest.FallbackURLs = []string{srv.URL + "/2", srv.URL + "/3", srv.URL + "/4"}
	cfg.SpeedTest.TimeoutSec = 10
	cfg.SpeedTest.DownloadMB = 1
	cfg.SpeedTest.Streams = 1

	pc := &proxyclient.Client{Transport: &http.Transport{}}
	defer pc.Transport.CloseIdleConnections()
	got := (&Runner{cfg: cfg}).measureDownloadSpeed(context.Background(), pc)
	if !hit4.Load() || got <= 0 {
		t.Fatalf("4th fallback URL starved or failed: hit4=%v speed=%.2f", hit4.Load(), got)
	}
}

func TestB3SpeedClampsExtremeConfig(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	cfg := config.DefaultConfig()
	cfg.SpeedTest.DownloadURL = srv.URL
	cfg.SpeedTest.FallbackURLs = nil
	cfg.SpeedTest.Streams = 1_000_000
	cfg.SpeedTest.TimeoutSec = 1 << 40
	cfg.SpeedTest.DownloadMB = 1 << 45

	streams, perStream := downloadStreamBudget(1024*1024, cfg.SpeedTest.Streams)
	if streams != config.MaxSpeedStreams || perStream != (1024*1024)/config.MaxSpeedStreams {
		t.Fatalf("downloadStreamBudget failed to clamp streams: streams=%d perStream=%d", streams, perStream)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	pc := &proxyclient.Client{Transport: &http.Transport{}}
	defer pc.Transport.CloseIdleConnections()
	if got := (&Runner{cfg: cfg}).measureDownloadSpeed(ctx, pc); got != 0 {
		t.Fatalf("expected 0 speed on 500 response, got %.2f", got)
	}
}

func TestB3ClassifyRequestErrorStripsURLs(t *testing.T) {
	err := &url.Error{
		Op:  "Get",
		URL: "https://example.invalid/timeout?auth=1&tls=2",
		Err: errors.New("GET https://example.invalid/timeout?auth=1&tls=2 returned unexpected status 418"),
	}
	_, got := classifyRequestError(err)
	for _, bad := range []string{"超时", "认证", "TLS", "证书"} {
		if strings.Contains(got, bad) {
			t.Fatalf("URL keywords leaked into error classification: %q", got)
		}
	}
}

func TestB3DetectLandingGeoValidatesIPAndISO2(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Host {
		case "cp.cloudflare.com":
			fmt.Fprint(w, "ip=not-an-ip\nloc=12\n")
		case "www.cloudflare.com":
			fmt.Fprint(w, "ip=203.0.113.9\nloc=USA\n")
		case "api.ip.sb":
			fmt.Fprint(w, `{"ip":"203.0.113.10","country_code":"SG"}`)
		default:
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer srv.Close()
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, "tcp", srv.Listener.Addr().String())
		},
	}
	defer tr.CloseIdleConnections()
	ip, cc := (&Runner{}).detectLandingGeo(context.Background(), &proxyclient.Client{Transport: tr})
	if ip != "203.0.113.10" || cc != "SG" {
		t.Fatalf("expected invalid IP/ISO2 rejected and valid fallback accepted, got ip=%q cc=%q", ip, cc)
	}
}

func TestB3CutUnlockResultsPreservesTimeoutReason(t *testing.T) {
	unlocks := map[string]unlock.Result{
		"real_timeout": {PlatformID: "real_timeout", Status: unlock.StatusError, Reason: "timeout", Err: context.DeadlineExceeded},
		"budget_cut":   {PlatformID: "budget_cut", Status: unlock.StatusError, Reason: "", Err: context.DeadlineExceeded},
	}
	cutUnlockResults(unlocks)
	if unlocks["real_timeout"].Status != unlock.StatusError || unlocks["real_timeout"].Reason != "timeout" {
		t.Fatalf("real platform timeout overwritten: %+v", unlocks["real_timeout"])
	}
	if unlocks["budget_cut"].Status != unlock.StatusSkipped {
		t.Fatalf("budget-cut entry should be marked skipped: %+v", unlocks["budget_cut"])
	}
}

func TestB3ReusedRowCountResetsBetweenRunAll(t *testing.T) {
	cfg := skipIfDeadConfig(true)
	cfg.SpeedTest.Enabled = false
	cfg.Unlock.Enabled = false
	r := NewRunner(cfg)

	dup1 := deadTestEntry("127.0.0.1", 9)
	dup2 := dup1
	dup2.Index, dup2.Name = 2, "dup2"
	_ = r.RunAll(context.Background(), []parser.NodeEntry{dup1, dup2}, nil)
	if got := r.ReusedRowCount(); got != 1 {
		t.Fatalf("first RunAll ReusedRowCount = %d, want 1", got)
	}
	_ = r.RunAll(context.Background(), []parser.NodeEntry{deadTestEntry("127.0.0.1", 9)}, nil)
	if got := r.ReusedRowCount(); got != 0 {
		t.Fatalf("second RunAll did not reset ReusedRowCount: got %d, want 0", got)
	}
}

func TestB3SharedNodeBudgetAcrossRetryDead(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(10 * time.Second):
		}
	}))
	defer srv.Close()
	pHost, pPort := startLocalHTTPProxy(t)

	cfg := config.DefaultConfig()
	cfg.Network.NodeTimeoutSec = 2
	cfg.Latency.Enabled = true
	cfg.Latency.ProbeURL = srv.URL
	cfg.Latency.FallbackProbeURL = srv.URL
	cfg.Latency.TimeoutMS = 5000
	cfg.Latency.PingCount = 1
	cfg.SpeedTest.Enabled = false
	cfg.Unlock.Enabled = false
	cfg.Advanced.Retry.Enabled = true
	cfg.Advanced.Retry.RetryDead = true
	cfg.Advanced.Retry.MaxAttempts = 3

	rep := NewRunner(cfg).testSingleNode(context.Background(), deadTestEntry(pHost, pPort))
	if rep.Alive || rep.FailureKind != "budget" || !rep.Truncated || rep.SpeedFailed || rep.Retried || rep.Attempts != 1 {
		t.Fatalf("expected shared budget to stop retry without SpeedFailed, got %+v", rep)
	}
	if !isNonRetryableDeadError(NodeReport{Truncated: true}) {
		t.Fatal("isNonRetryableDeadError must return true when Truncated=true")
	}
}

func TestB3TimingCollectorPairsConnectByAddr(t *testing.T) {
	tc := newTimingCollector(time.Now())
	tr := tc.trace()
	var wg sync.WaitGroup
	wg.Add(1)
	tr.ConnectStart("tcp", "2001:db8::1:443")
	time.Sleep(80 * time.Millisecond)
	tr.ConnectStart("tcp", "192.0.2.1:443")
	time.Sleep(10 * time.Millisecond)
	go func() {
		defer wg.Done()
		tr.ConnectDone("tcp", "192.0.2.1:443", nil)
	}()
	wg.Wait()
	tr.ConnectDone("tcp", "2001:db8::1:443", errors.New("canceled"))

	tc.mu.Lock()
	tcpDur := tc.connectDone.Sub(tc.connectStart)
	tc.mu.Unlock()
	if tcpDur >= 60*time.Millisecond {
		t.Fatalf("ConnectStart of failed IPv6 polluted IPv4 TCP duration: %v", tcpDur)
	}
}
