package tester

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/antryx/nodechecker/internal/config"
	"github.com/antryx/nodechecker/internal/debuglog"
	"github.com/antryx/nodechecker/internal/parser"
	"github.com/antryx/nodechecker/internal/proxyclient"
)

func loadSingleTrace(t *testing.T, logDir string) debuglog.NodeTrace {
	t.Helper()
	matches, err := filepath.Glob(filepath.Join(logDir, "node-traces", "*.json"))
	if err != nil || len(matches) != 1 {
		t.Fatalf("expected 1 trace file, got %v (err=%v)", matches, err)
	}
	data, err := os.ReadFile(matches[0])
	if err != nil {
		t.Fatalf("read trace: %v", err)
	}
	var tr debuglog.NodeTrace
	if err := json.Unmarshal(data, &tr); err != nil {
		t.Fatalf("unmarshal trace: %v", err)
	}
	return tr
}

func TestP5RetryZeroSpeedSkipsStages123(t *testing.T) {
	var probeHits, downHits atomic.Int32
	// 阶段 4 每次尝试会并发 Streams 条流，首次尝试的全部流都要返回空体才算带宽为 0。
	streams := int32(config.DefaultConfig().SpeedTest.Streams)
	payload := bytes.Repeat([]byte("P"), 2*1024*1024)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/generate_24":
			probeHits.Add(1)
			w.WriteHeader(http.StatusNoContent)
		case "/down":
			if downHits.Add(1) <= streams {
				// 首次尝试返回空体制造带宽为 0，触发仅重测阶段 4
				w.WriteHeader(http.StatusOK)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(payload)
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer target.Close()
	pHost, pPort := startLocalHTTPProxy(t)

	cfg := config.DefaultConfig()
	cfg.Latency.ProbeURL = target.URL + "/generate_24"
	cfg.Latency.FallbackProbeURL = target.URL + "/generate_24"
	cfg.Latency.PingCount = 3
	cfg.Latency.TimeoutMS = 1200
	cfg.SpeedTest.Enabled = true
	cfg.SpeedTest.DownloadURL = target.URL + "/down"
	cfg.SpeedTest.FallbackURLs = nil
	cfg.SpeedTest.DownloadMB = 2
	cfg.SpeedTest.TimeoutSec = 5
	cfg.Unlock.Enabled = false
	cfg.Advanced.Retry.Enabled = true
	cfg.Advanced.Retry.RetryDead = false
	cfg.Advanced.Retry.RetryZeroSpeed = true
	cfg.Advanced.Retry.MaxAttempts = 2

	sink, err := debuglog.Init(debuglog.Options{Enabled: true, Dir: t.TempDir()})
	if err != nil {
		t.Fatalf("debuglog.Init: %v", err)
	}
	runner := NewRunner(cfg)
	runner.SetDiagnostics(sink, true)

	entry := parser.NodeEntry{
		Index:  1,
		Name:   "阶段重测节点",
		Type:   "http",
		Server: pHost + ":" + strconv.Itoa(pPort),
		RawConfig: map[string]any{
			"name":   "阶段重测节点",
			"type":   "http",
			"server": pHost,
			"port":   pPort,
		},
	}

	rep := runner.testSingleNode(context.Background(), entry)
	if !rep.Alive || rep.BandwidthMBps <= 0 || rep.SpeedFailed {
		t.Fatalf("expected recovered speed after stage-only retry, got %+v", rep)
	}
	if !rep.Retried || rep.Attempts != 2 || rep.RetryReason != "带宽为 0" {
		t.Fatalf("unexpected retry metadata: retried=%v attempts=%d reason=%q", rep.Retried, rep.Attempts, rep.RetryReason)
	}
	if got := probeHits.Load(); got != int32(1+cfg.Latency.PingCount) {
		t.Fatalf("latency stage should run once (%d hits), got %d", 1+cfg.Latency.PingCount, got)
	}
	if got, want := downHits.Load(), 2*streams; got != want {
		t.Fatalf("speed stage should run twice (%d down hits), got %d", want, got)
	}

	tr := loadSingleTrace(t, sink.RunDir())
	if tr.Attempts != 2 {
		t.Fatalf("trace attempts = %d, want 2", tr.Attempts)
	}
	var s1, s2, s4 int
	for _, st := range tr.Stages {
		switch {
		case strings.HasPrefix(st.Name, "阶段1"):
			s1++
		case strings.HasPrefix(st.Name, "阶段2"):
			s2++
		case strings.HasPrefix(st.Name, "阶段4"):
			s4++
		}
	}
	if s1 != 1 || s2 != 1 || s4 != 2 {
		t.Fatalf("unexpected stage counts s1=%d s2=%d s4=%d stages=%+v", s1, s2, s4, tr.Stages)
	}
}

func TestP5RetryZeroSpeedRespectsMaxAttempts3(t *testing.T) {
	var probeHits, downHits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/generate_24" {
			probeHits.Add(1)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		downHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()
	pHost, pPort := startLocalHTTPProxy(t)

	cfg := config.DefaultConfig()
	cfg.Latency.ProbeURL = target.URL + "/generate_24"
	cfg.Latency.FallbackProbeURL = target.URL + "/generate_24"
	cfg.Latency.PingCount = 2
	cfg.Latency.TimeoutMS = 1200
	cfg.SpeedTest.Enabled = true
	cfg.SpeedTest.DownloadURL = target.URL + "/down"
	cfg.SpeedTest.FallbackURLs = nil
	cfg.SpeedTest.DownloadMB = 1
	cfg.SpeedTest.TimeoutSec = 2
	cfg.Unlock.Enabled = false
	cfg.Advanced.Retry.Enabled = true
	cfg.Advanced.Retry.RetryZeroSpeed = true
	cfg.Advanced.Retry.MaxAttempts = 3

	entry := parser.NodeEntry{
		Index:  1,
		Name:   "三次上限",
		Type:   "http",
		Server: pHost + ":" + strconv.Itoa(pPort),
		RawConfig: map[string]any{
			"name":   "三次上限",
			"type":   "http",
			"server": pHost,
			"port":   pPort,
		},
	}

	rep := NewRunner(cfg).testSingleNode(context.Background(), entry)
	if !rep.Alive || !rep.Retried || rep.Attempts != 3 || !rep.SpeedFailed || rep.RetryReason != "带宽为 0" {
		t.Fatalf("unexpected report: %+v", rep)
	}
	if want := 3 * int32(config.DefaultConfig().SpeedTest.Streams); probeHits.Load() != 3 || downHits.Load() != want {
		t.Fatalf("probeHits=%d downHits=%d, want 3 and %d", probeHits.Load(), downHits.Load(), want)
	}
}

func TestP5SpeedRejects3xxAndFollowsValidRedirect(t *testing.T) {
	body := bytes.Repeat([]byte("X"), 128*1024)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/300":
			w.WriteHeader(http.StatusMultipleChoices)
			_, _ = w.Write(body)
		case "/302-no-loc":
			w.WriteHeader(http.StatusFound)
			_, _ = w.Write(body)
		case "/304":
			w.WriteHeader(http.StatusNotModified)
		case "/302-ok":
			http.Redirect(w, r, "/target", http.StatusFound)
		case "/target":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(body)
		}
	}))
	defer srv.Close()

	pc := &proxyclient.Client{Transport: &http.Transport{}}
	defer pc.Transport.CloseIdleConnections()
	r := &Runner{}

	for _, p := range []string{"/300", "/302-no-loc", "/304"} {
		if res := r.tryDownloadStreamsDetailed(context.Background(), pc, srv.URL+p, 1024*1024, 1, 3*time.Second, 0); res.ok || res.mbps != 0 {
			t.Fatalf("path %s should be rejected, got speed=%v ok=%v", p, res.mbps, res.ok)
		}
	}
	if res := r.tryDownloadStreamsDetailed(context.Background(), pc, srv.URL+"/302-ok", 1024*1024, 1, 3*time.Second, 0); !res.ok || res.mbps <= 0 {
		t.Fatalf("valid 302 redirect should succeed, got speed=%v ok=%v", res.mbps, res.ok)
	}
}

func TestP5SpeedExcludesHandshakeAndUsesSteadyState(t *testing.T) {
	t.Run("excludes-header-wait", func(t *testing.T) {
		payload := bytes.Repeat([]byte("Z"), 2*1024*1024)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			time.Sleep(350 * time.Millisecond)
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(payload)
		}))
		defer srv.Close()

		pc := &proxyclient.Client{Transport: &http.Transport{}}
		defer pc.Transport.CloseIdleConnections()
		res := (&Runner{}).tryDownloadStreamsDetailed(context.Background(), pc, srv.URL, int64(len(payload)), 1, 5*time.Second, 0)
		if !res.ok {
			t.Fatalf("expected success")
		}
		if res.connectMs < 250 {
			t.Fatalf("connectMs = %.1f, expected >= 250ms", res.connectMs)
		}
		// 若把 350ms 建连算进分母，2MB 最高只有 ~5.7 MB/s；排除后应在数十 MB/s 以上
		if res.mbps < 15 {
			t.Fatalf("expected handshake wait excluded from throughput, got %.2f MB/s (transfer=%.1fms)", res.mbps, res.transferMs)
		}
	})

	t.Run("uses-steady-state-after-slow-start", func(t *testing.T) {
		slowChunk := bytes.Repeat([]byte("S"), 64*1024)
		fastChunk := bytes.Repeat([]byte("F"), 64*1024)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			fl, _ := w.(http.Flusher)
			w.WriteHeader(http.StatusOK)
			// 先以低速吐 3×64KB ≈ 192KB（跨越 200ms 与 128KB 预热阈值）
			for range 3 {
				_, _ = w.Write(slowChunk)
				if fl != nil {
					fl.Flush()
				}
				time.Sleep(200 * time.Millisecond)
			}
			// 随后稳态约 3.2 MB/s（每 20ms 发 64KB，共 90 块 ≈ 5.6MB / 1.8s）
			// 1.8s 是为了让 1.5s 稳态窗口能在 EOF 之前读满（窗口固定为 1.5s）
			for range 90 {
				_, _ = w.Write(fastChunk)
				if fl != nil {
					fl.Flush()
				}
				time.Sleep(20 * time.Millisecond)
			}
		}))
		defer srv.Close()

		pc := &proxyclient.Client{Transport: &http.Transport{}}
		defer pc.Transport.CloseIdleConnections()
		res := (&Runner{}).tryDownloadStreamsDetailed(context.Background(), pc, srv.URL, 8*1024*1024, 1, 10*time.Second, 0)
		if !res.ok || !res.steady {
			t.Fatalf("expected steady-state measurement, got %+v", res)
		}
		if res.mbps < 2.0 || res.mbps > 5.0 {
			t.Fatalf("steady throughput out of expected range [2.0, 5.0]: %+v", res)
		}
	})
}

func TestP5SpeedFallbackSharesTotalBudgetAndHeaderTimeout(t *testing.T) {
	t.Run("all-hanging-capped-at-total-timeout", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-r.Context().Done():
			case <-time.After(10 * time.Second):
			}
		}))
		defer srv.Close()

		cfg := config.DefaultConfig()
		cfg.SpeedTest.DownloadURL = srv.URL + "/1"
		cfg.SpeedTest.FallbackURLs = []string{srv.URL + "/2", srv.URL + "/3", srv.URL + "/4"}
		cfg.SpeedTest.TimeoutSec = 2
		cfg.SpeedTest.DownloadMB = 1
		cfg.SpeedTest.Streams = 1

		pc := &proxyclient.Client{Transport: &http.Transport{}}
		defer pc.Transport.CloseIdleConnections()

		start := time.Now()
		got := (&Runner{cfg: cfg}).measureDownloadSpeed(context.Background(), pc)
		elapsed := time.Since(start)
		if got != 0 {
			t.Fatalf("expected 0 speed, got %.2f", got)
		}
		if elapsed > 3500*time.Millisecond {
			t.Fatalf("fallback chain ignored total budget: elapsed %v", elapsed)
		}
	})

	t.Run("first-hang-aborts-at-header-timeout-and-falls-back", func(t *testing.T) {
		payload := bytes.Repeat([]byte("G"), 1024*1024)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/hang" {
				select {
				case <-r.Context().Done():
				case <-time.After(15 * time.Second):
				}
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(payload)
		}))
		defer srv.Close()

		cfg := config.DefaultConfig()
		cfg.SpeedTest.DownloadURL = srv.URL + "/hang"
		cfg.SpeedTest.FallbackURLs = []string{srv.URL + "/good"}
		cfg.SpeedTest.TimeoutSec = 6
		cfg.SpeedTest.DownloadMB = 1
		cfg.SpeedTest.Streams = 1

		pc := &proxyclient.Client{Transport: &http.Transport{}}
		defer pc.Transport.CloseIdleConnections()

		start := time.Now()
		got := (&Runner{cfg: cfg}).measureDownloadSpeed(context.Background(), pc)
		elapsed := time.Since(start)
		if got <= 0 {
			t.Fatalf("expected fallback speed > 0, got %.2f (elapsed %v)", got, elapsed)
		}
		if elapsed > 5500*time.Millisecond {
			t.Fatalf("expected header timeout (~4s) to leave room for fallback, elapsed %v", elapsed)
		}
	})
}

func TestP5SpeedMultiStreamIgnoresHungExtraStream(t *testing.T) {
	var hits atomic.Int32
	payload := bytes.Repeat([]byte("M"), 1024*1024)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits.Add(1) == 1 {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(payload)
			return
		}
		select {
		case <-r.Context().Done():
		case <-time.After(10 * time.Second):
		}
	}))
	defer srv.Close()

	pc := &proxyclient.Client{Transport: &http.Transport{}}
	defer pc.Transport.CloseIdleConnections()
	res := (&Runner{}).tryDownloadStreamsDetailed(context.Background(), pc, srv.URL, int64(len(payload)), 2, 5*time.Second, 1500*time.Millisecond)
	if !res.ok {
		t.Fatalf("expected single healthy stream to succeed")
	}
	if res.transferMs >= 500 {
		t.Fatalf("hung second stream dragged accepted transfer time: %+v", res)
	}
}

func TestP5LatencySkipsFallbackOnAuthFailure(t *testing.T) {
	var dialHits atomic.Int32
	tr := &http.Transport{
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			dialHits.Add(1)
			return nil, errors.New("authentication failed")
		},
	}
	defer tr.CloseIdleConnections()

	cfg := config.DefaultConfig()
	cfg.Latency.ProbeURL = "http://probe.invalid/1"
	cfg.Latency.FallbackProbeURL = "http://probe.invalid/2"
	cfg.Latency.PingCount = 3
	cfg.Latency.TimeoutMS = 500

	var rep NodeReport
	(&Runner{cfg: cfg}).measureLatencySuite(context.Background(), &proxyclient.Client{Transport: tr}, &rep)
	if rep.Alive || rep.FailureKind != "network" || rep.ErrorMsg != "认证失败（密码 / UUID 错误）" {
		t.Fatalf("unexpected report: %+v", rep)
	}
	if got := dialHits.Load(); got != 1 {
		t.Fatalf("expected fallback probe skipped on auth failure (1 hit), got %d", got)
	}
}

// TestP5LatencyFallbackSharesTotalBudget 守住「备用探测共享首源超时预算」：
// 首源把 timeout_ms 全耗光（挂起）时不再发起第二次完整超时的探测——实测 221 节点里
// 60 个走这条路，两次都失败、合计 183s，救回 0 个。首源快速失败时仍会做第二意见。
func TestP5LatencyFallbackSharesTotalBudget(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/hang" {
			select {
			case <-r.Context().Done():
			case <-time.After(10 * time.Second):
			}
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer target.Close()
	pHost, pPort := startLocalHTTPProxy(t)

	cfg := config.DefaultConfig()
	cfg.Latency.ProbeURL = target.URL + "/hang"
	cfg.Latency.FallbackProbeURL = target.URL + "/ok"
	cfg.Latency.PingCount = 1
	cfg.Latency.TimeoutMS = 500
	cfg.SpeedTest.Enabled = false
	cfg.Unlock.Enabled = false
	cfg.Advanced.Retry.Enabled = false

	start := time.Now()
	rep := NewRunner(cfg).testSingleNode(context.Background(), deadTestEntry(pHost, pPort))
	elapsed := time.Since(start)

	if rep.Alive {
		t.Fatalf("首源挂起应判不可达（备用探测不再续命），got %+v", rep)
	}
	if elapsed > 900*time.Millisecond {
		t.Fatalf("elapsed=%v，备用探测多等了一个完整超时（预算未共享）", elapsed)
	}

	// 首源快速失败（连接被拒）时，剩余预算足够，备用探测仍应救回节点。
	fast := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer fast.Close()
	cfg2 := config.DefaultConfig()
	cfg2.Latency.ProbeURL = "http://127.0.0.1:1/unreachable" // 立即拒绝
	cfg2.Latency.FallbackProbeURL = fast.URL
	cfg2.Latency.PingCount = 1
	cfg2.Latency.TimeoutMS = 2000
	cfg2.SpeedTest.Enabled = false
	cfg2.Unlock.Enabled = false
	cfg2.Advanced.Retry.Enabled = false
	rep2 := NewRunner(cfg2).testSingleNode(context.Background(), deadTestEntry(pHost, pPort))
	if !rep2.Alive {
		t.Fatalf("首源快速失败时备用探测应救回节点，got %+v", rep2)
	}
}
