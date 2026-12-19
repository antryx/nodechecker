package tester

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/antryx/nodechecker/internal/config"
	"github.com/antryx/nodechecker/internal/parser"
	"github.com/antryx/nodechecker/internal/unlock"
)

// startLocalHTTPProxyOnlyFor 与 startLocalHTTPProxy 相同，但只转发目标 host；
// 其他目标（落地识别用的 cloudflare / ip.sb 等）一律挂起直到客户端放弃，
// 让「落地识别」阶段在没有外网的环境里也能确定性地卡住。
func startLocalHTTPProxyOnlyFor(t *testing.T, allowHost string) (host string, port int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen proxy: %v", err)
	}
	// 挂到客户端放弃为止；30s 兜底防止 Close() 等待未退出的 handler 把整个测试卡死
	hang := func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(30 * time.Second):
		}
	}
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodConnect {
				if r.Host != allowHost {
					hang(w, r)
					return
				}
				if !isLoopbackTestHost(r.Host) {
					http.Error(w, "test proxy refuses non-loopback CONNECT", http.StatusBadGateway)
					return
				}
				destConn, dialErr := net.Dial("tcp", r.Host)
				if dialErr != nil {
					http.Error(w, dialErr.Error(), http.StatusServiceUnavailable)
					return
				}
				hj, ok := w.(http.Hijacker)
				if !ok {
					destConn.Close()
					return
				}
				clientConn, _, hjErr := hj.Hijack()
				if hjErr != nil {
					destConn.Close()
					return
				}
				_, _ = clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
				go func() {
					defer destConn.Close()
					defer clientConn.Close()
					_, _ = io.Copy(destConn, clientConn)
				}()
				_, _ = io.Copy(clientConn, destConn)
				return
			}
			if r.URL.Host != allowHost {
				hang(w, r)
				return
			}
			if !isLoopbackTestHost(r.URL.Host) {
				http.Error(w, "test proxy refuses non-loopback request", http.StatusBadGateway)
				return
			}
			outReq, reqErr := http.NewRequestWithContext(r.Context(), r.Method, r.URL.String(), r.Body)
			if reqErr != nil {
				http.Error(w, reqErr.Error(), http.StatusBadRequest)
				return
			}
			resp, doErr := http.DefaultTransport.RoundTrip(outReq)
			if doErr != nil {
				http.Error(w, doErr.Error(), http.StatusBadGateway)
				return
			}
			defer resp.Body.Close()
			for k, vv := range resp.Header {
				for _, v := range vv {
					w.Header().Add(k, v)
				}
			}
			w.WriteHeader(resp.StatusCode)
			_, _ = io.Copy(w, resp.Body)
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	addr := ln.Addr().(*net.TCPAddr)
	return "127.0.0.1", addr.Port
}

// budgetTestEntry 构造一个指向本地 HTTP 代理的节点
func budgetTestEntry(name, host string, port int) parser.NodeEntry {
	return parser.NodeEntry{
		Index:  1,
		Name:   name,
		Type:   "http",
		Server: host + ":" + strconv.Itoa(port),
		RawConfig: map[string]any{
			"name":   name,
			"type":   "http",
			"server": host,
			"port":   port,
		},
	}
}

// newBudgetTarget 启动探测目标：/generate_204 立即 204；/down 挂起直到客户端放弃并计数
func newBudgetTarget(t *testing.T) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var downHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/generate_204":
			w.WriteHeader(http.StatusNoContent)
		case "/down":
			downHits.Add(1)
			select {
			case <-r.Context().Done():
			case <-time.After(30 * time.Second):
			}
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &downHits
}

func budgetTestConfig(target *httptest.Server) *config.Config {
	cfg := config.DefaultConfig()
	cfg.Network.Concurrent = 1
	cfg.Latency.Enabled = true
	cfg.Latency.ProbeURL = target.URL + "/generate_204"
	cfg.Latency.FallbackProbeURL = target.URL + "/generate_204"
	cfg.Latency.PingCount = 2
	cfg.Latency.TimeoutMS = 1500
	cfg.SpeedTest.Enabled = true
	cfg.SpeedTest.DownloadURL = target.URL + "/down"
	cfg.SpeedTest.FallbackURLs = nil
	cfg.SpeedTest.DownloadMB = 4
	cfg.SpeedTest.TimeoutSec = 20
	cfg.Unlock.Enabled = false
	cfg.Advanced.Retry.Enabled = true
	cfg.Advanced.Retry.MaxAttempts = 2
	cfg.Advanced.Retry.RetryDead = true
	cfg.Advanced.Retry.RetryZeroSpeed = true
	return cfg
}

func TestNodeBudgetHelperSemantics(t *testing.T) {
	off := newNodeBudget(0)
	off.settle(time.Hour)
	if off.exhausted() {
		t.Fatalf("disabled budget must never report exhausted")
	}
	ctx, cancel := off.context(context.Background())
	if _, hasDeadline := ctx.Deadline(); hasDeadline {
		t.Fatalf("disabled budget must not add a deadline")
	}
	cancel()
	var rep NodeReport
	if off.markTruncated(&rep, "带宽测速", nil, time.Now()) || rep.Truncated {
		t.Fatalf("disabled budget must not mark truncated")
	}

	on := newNodeBudget(5 * time.Second)
	on.settle(2 * time.Second)
	if on.exhausted() || on.remaining != 3*time.Second {
		t.Fatalf("remaining = %v, want 3s and not exhausted", on.remaining)
	}
	ctx, cancel = on.context(context.Background())
	deadline, hasDeadline := ctx.Deadline()
	if !hasDeadline || time.Until(deadline) > 3*time.Second || time.Until(deadline) < 2*time.Second {
		t.Fatalf("stage ctx deadline = %v, want ≈ now+3s", time.Until(deadline))
	}
	cancel()

	on.settle(10 * time.Second)
	if !on.exhausted() || on.remaining != 0 {
		t.Fatalf("remaining = %v, want clamped to 0 and exhausted", on.remaining)
	}
	rep = NodeReport{Alive: true}
	if !on.markTruncated(&rep, "带宽测速", nil, time.Now()) {
		t.Fatalf("exhausted budget must mark truncated")
	}
	if !rep.Truncated || rep.TruncatedStage != "带宽测速" || !rep.Alive {
		t.Fatalf("markTruncated must only annotate, got %+v", rep)
	}
}

// 预算在「落地识别」阶段耗尽：节点保持可用、后续阶段跳过、不触发重测。
// 用只转发探测目标的代理让落地识别在没有外网时也确定性地卡住。
func TestNodeBudgetTruncatesAtGeoKeepsAliveAndSkipsRest(t *testing.T) {
	target, downHits := newBudgetTarget(t)
	targetHost := strings.TrimPrefix(target.URL, "http://")
	pHost, pPort := startLocalHTTPProxyOnlyFor(t, targetHost)

	cfg := budgetTestConfig(target)
	cfg.Network.NodeTimeoutSec = 1

	rep := NewRunner(cfg).testSingleNode(context.Background(), budgetTestEntry("预算截断-落地", pHost, pPort))

	if !rep.Alive {
		t.Fatalf("truncated node must stay alive, got error: %s", rep.ErrorMsg)
	}
	if !rep.Truncated || rep.TruncatedStage != "落地识别" {
		t.Fatalf("expected truncation at 落地识别, got %+v", rep)
	}
	if rep.FailureKind != "" || rep.ErrorMsg != "" {
		t.Fatalf("truncated alive node must not carry failure, got kind=%q msg=%q", rep.FailureKind, rep.ErrorMsg)
	}
	if rep.BandwidthMBps != 0 || downHits.Load() != 0 {
		t.Fatalf("speed stage must be skipped after truncation: bandwidth=%.2f downHits=%d", rep.BandwidthMBps, downHits.Load())
	}
	if rep.Retried || rep.Attempts != 1 {
		t.Fatalf("truncated node must not be re-tested: retried=%v attempts=%d", rep.Retried, rep.Attempts)
	}
}

// 预算在「带宽测速」阶段耗尽：延迟/落地结果保留，带宽 0，标记为截断而非重测。
func TestNodeBudgetTruncatesAtSpeedStage(t *testing.T) {
	target, downHits := newBudgetTarget(t)
	pHost, pPort := startLocalHTTPProxy(t)

	cfg := budgetTestConfig(target)
	cfg.Network.NodeTimeoutSec = 3

	start := time.Now()
	rep := NewRunner(cfg).testSingleNode(context.Background(), budgetTestEntry("预算截断-测速", pHost, pPort))

	if !rep.Alive || rep.TTFBMs <= 0 {
		t.Fatalf("latency results must be preserved, got %+v", rep)
	}
	if !rep.Truncated || rep.TruncatedStage != "带宽测速" {
		t.Fatalf("expected truncation at 带宽测速, got %+v", rep)
	}
	if downHits.Load() == 0 {
		t.Fatalf("speed stage should have started before being cut")
	}
	if rep.BandwidthMBps != 0 || rep.Retried || rep.Attempts != 1 {
		t.Fatalf("truncated speed must be 0 without re-test: bw=%.2f retried=%v attempts=%d", rep.BandwidthMBps, rep.Retried, rep.Attempts)
	}
	// 测速超时 20s，预算 3s：预算必须真的把下载掐断，而不是等测速自己超时
	if elapsed := time.Since(start); elapsed > 10*time.Second {
		t.Fatalf("budget did not cut the hanging download, elapsed %v", elapsed)
	}
}

// 对照：预算为 0（关闭）时行为与引入前一致——下载挂起直到测速自身超时，带宽 0 并按规则重测。
func TestNodeBudgetDisabledKeepsLegacyZeroSpeedRetry(t *testing.T) {
	target, _ := newBudgetTarget(t)
	pHost, pPort := startLocalHTTPProxy(t)

	cfg := budgetTestConfig(target)
	cfg.Network.NodeTimeoutSec = 0
	cfg.SpeedTest.TimeoutSec = 1

	rep := NewRunner(cfg).testSingleNode(context.Background(), budgetTestEntry("预算关闭对照", pHost, pPort))

	if !rep.Alive {
		t.Fatalf("node should stay alive, got error: %s", rep.ErrorMsg)
	}
	if rep.Truncated || rep.TruncatedStage != "" {
		t.Fatalf("disabled budget must not mark truncated, got %+v", rep)
	}
	if rep.BandwidthMBps != 0 || !rep.Retried || rep.Attempts != 2 || rep.RetryReason != "带宽为 0" {
		t.Fatalf("legacy zero-speed retry expected: bw=%.2f retried=%v attempts=%d reason=%q", rep.BandwidthMBps, rep.Retried, rep.Attempts, rep.RetryReason)
	}
}

// 预算在冷启动探测期间就耗尽（预算配得比探测超时还短）：必须报「没测完」而不是「不可达」，且不重测。
func TestNodeBudgetCutDuringColdProbeIsNotReportedDead(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select { // 所有请求挂起到客户端放弃；30s 兜底
		case <-r.Context().Done():
		case <-time.After(30 * time.Second):
		}
	}))
	t.Cleanup(srv.Close)
	pHost, pPort := startLocalHTTPProxy(t)

	cfg := budgetTestConfig(srv)
	cfg.Latency.TimeoutMS = 5000
	cfg.Latency.PingCount = 1
	cfg.SpeedTest.Enabled = false
	cfg.Network.NodeTimeoutSec = 1

	rep := NewRunner(cfg).testSingleNode(context.Background(), budgetTestEntry("预算截断-冷启动", pHost, pPort))

	if rep.Alive {
		t.Fatalf("cold probe cut by budget cannot confirm liveness")
	}
	if rep.FailureKind != "budget" || !strings.Contains(rep.ErrorMsg, "单节点总预算耗尽") {
		t.Fatalf("budget cut must be classified as budget, got kind=%q msg=%q", rep.FailureKind, rep.ErrorMsg)
	}
	if rep.Retried || rep.Attempts != 1 {
		t.Fatalf("budget-cut node must not be re-tested: retried=%v attempts=%d", rep.Retried, rep.Attempts)
	}
}

// 预算耗尽后，解锁结果里因 ctx 取消而失败/跳过的平台应标成「未检测」，已得出结论的保持原样。
func TestCutUnlockResultsMarksCancelledAsSkipped(t *testing.T) {
	unlocks := map[string]unlock.Result{
		"done":     {PlatformID: "done", Status: unlock.StatusUnlocked, Region: "US"},
		"locked":   {PlatformID: "locked", Status: unlock.StatusLocked},
		"cut":      {PlatformID: "cut", Status: unlock.StatusError, Err: context.DeadlineExceeded},
		"queued":   {PlatformID: "queued", Status: unlock.StatusSkipped, Err: context.Canceled},
		"neterr":   {PlatformID: "neterr", Status: unlock.StatusError, Err: fmt.Errorf("connection reset by peer")},
		"noresult": {PlatformID: "noresult", Status: unlock.StatusError, Err: nil},
	}
	cutUnlockResults(unlocks)

	if unlocks["done"].Status != unlock.StatusUnlocked || unlocks["done"].Note != "" {
		t.Fatalf("finished platform must stay untouched: %+v", unlocks["done"])
	}
	if unlocks["locked"].Status != unlock.StatusLocked || unlocks["locked"].Note != "" {
		t.Fatalf("locked platform must stay untouched: %+v", unlocks["locked"])
	}
	for _, id := range []string{"cut", "queued"} {
		if unlocks[id].Status != unlock.StatusSkipped || unlocks[id].Note != nodeBudgetCutNote {
			t.Fatalf("%s should be marked skipped with budget note, got %+v", id, unlocks[id])
		}
	}
	if unlocks["neterr"].Status != unlock.StatusError || unlocks["neterr"].Note != "" {
		t.Fatalf("genuine network error must not be relabelled: %+v", unlocks["neterr"])
	}
	if unlocks["noresult"].Status != unlock.StatusError || unlocks["noresult"].Note != "" {
		t.Fatalf("result without ctx error must not be relabelled: %+v", unlocks["noresult"])
	}
}
