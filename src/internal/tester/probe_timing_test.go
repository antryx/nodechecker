package tester

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/antryx/nodechecker/internal/config"
	"github.com/antryx/nodechecker/internal/proxyclient"
)

// timingTestClient 构造一个不经 mihomo 的探测客户端：所有连接都转到 dialAddr（TLS 不校验），
// dialDelay 用来确定性地放大「隧道建立」段，便于断言。
func timingTestClient(t *testing.T, dialAddr string, dialDelay time.Duration) *proxyclient.Client {
	t.Helper()
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			select {
			case <-time.After(dialDelay):
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			return (&net.Dialer{}).DialContext(ctx, network, dialAddr)
		},
	}
	t.Cleanup(tr.CloseIdleConnections)
	return &proxyclient.Client{Transport: tr}
}

// 冷启动探测应拆出 隧道建立 / TLS / 首包 三段，并随 NodeReport.ColdTiming 透传
func TestColdProbeTimingBreakdown(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(60 * time.Millisecond) // 放大「首包」段
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(srv.Close)
	p := timingTestClient(t, srv.Listener.Addr().String(), 40*time.Millisecond)

	cfg := config.DefaultConfig()
	cfg.Latency.Enabled = true
	cfg.Latency.ProbeURL = "https://probe.invalid/generate_204"
	cfg.Latency.FallbackProbeURL = "https://probe.invalid/generate_204"
	cfg.Latency.PingCount = 2
	cfg.Latency.TimeoutMS = 3000

	var rep NodeReport
	(&Runner{cfg: cfg}).measureLatencySuite(context.Background(), p, &rep)

	if !rep.Alive {
		t.Fatalf("expected live probe, got error: %s", rep.ErrorMsg)
	}
	ct := rep.ColdTiming
	if ct.TunnelMs < 35 {
		t.Errorf("TunnelMs = %.1f, want >= 35 (GetConn→TLS start must include the 40ms dial delay)", ct.TunnelMs)
	}
	if ct.ConnectMs >= 35 {
		t.Errorf("ConnectMs = %.1f: net.Dialer hook should only wrap the real TCP connect, not the dial delay", ct.ConnectMs)
	}
	if ct.TLSMs <= 0 {
		t.Errorf("TLSMs = %.1f, want > 0 for an https probe target", ct.TLSMs)
	}
	if ct.FirstByteMs < 50 {
		t.Errorf("FirstByteMs = %.1f, want >= 50 (handler sleeps 60ms)", ct.FirstByteMs)
	}
	if rep.TTFBMs < 90 {
		t.Errorf("TTFBMs = %.0f, want >= 90 (three segments sum)", rep.TTFBMs)
	}
	if detail := stage1Detail(&rep); !strings.Contains(detail, "隧道建立") || !strings.Contains(detail, "首包") {
		t.Errorf("stage1Detail should describe the breakdown, got %q", detail)
	}
}

// 探测失败时也要保留已捕获的分段：隧道建好但 TLS 握手卡住 → 只有隧道段有值
func TestColdProbeTimingKeepsPartialOnFailure(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, accErr := ln.Accept()
			if accErr != nil {
				return
			}
			go func() {
				time.Sleep(2 * time.Second) // 接受连接但永不应答，TLS 握手卡住
				_ = c.Close()
			}()
		}
	}()
	p := timingTestClient(t, ln.Addr().String(), 5*time.Millisecond)

	out := probeHTTPOnceTimed(context.Background(), p.HTTPClient(500*time.Millisecond, 3), "https://probe.invalid/generate_204", 500*time.Millisecond, true)
	if out.OK {
		t.Fatalf("probe against a silent listener must fail")
	}
	if !strings.Contains(out.Err, "超时") {
		t.Errorf("Err = %q, want timeout classification", out.Err)
	}
	if out.Timing.TunnelMs <= 0 || out.Timing.TLSMs != 0 || out.Timing.FirstByteMs != 0 {
		t.Errorf("Timing = %+v, want TunnelMs (GetConn→TLS start) only, no TLS/first-byte", out.Timing)
	}
}

func TestStage1DetailFormatting(t *testing.T) {
	live := NodeReport{Alive: true, TTFBMs: 2051, ColdTiming: ProbeTiming{TunnelMs: 1800, ConnectMs: 120, TLSMs: 120, FirstByteMs: 230}}
	if got, want := stage1Detail(&live), "TTFB 2051ms = 隧道建立 1800（其中 TCP 连接 120） + TLS 120 + 首包 230"; got != want {
		t.Errorf("live detail = %q, want %q", got, want)
	}
	dead := NodeReport{Alive: false, ErrorMsg: "TLS/握手失败", ColdTiming: ProbeTiming{TunnelMs: 1500}}
	if got, want := stage1Detail(&dead), "TLS/握手失败｜TTFB 0ms = 隧道建立 1500 + TLS 0 + 首包 0"; got != want {
		t.Errorf("dead detail = %q, want %q", got, want)
	}
	plain := NodeReport{Alive: true, ErrorMsg: "只有原因"}
	if got := stage1Detail(&plain); got != "只有原因" {
		t.Errorf("no-timing detail = %q, want plain reason", got)
	}
}
