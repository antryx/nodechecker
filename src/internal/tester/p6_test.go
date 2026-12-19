package tester

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/antryx/nodechecker/internal/config"
	"github.com/antryx/nodechecker/internal/parser"
	"github.com/antryx/nodechecker/internal/preflight"
	"github.com/antryx/nodechecker/internal/proxyclient"
)

func tlsClientForGeoTest(t *testing.T, srv *httptest.Server) *proxyclient.Client {
	t.Helper()
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	dialer := &net.Dialer{Timeout: 2 * time.Second}
	addr := srv.Listener.Addr().String()
	return &proxyclient.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:    pool,
				ServerName: "127.0.0.1",
			},
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return dialer.DialContext(ctx, network, addr)
			},
		},
	}
}

func TestP6ShouldSkipFallbackProbe(t *testing.T) {
	r := NewRunner(config.DefaultConfig())
	r.SetPreflightHints(preflight.Result{
		NoAnswer:    []string{"noans.example.com."},
		Unreachable: []string{"DEAD.Example.NET"},
	}.Hints())

	if !r.shouldSkipFallbackProbe("vless", "NOANS.example.com:443", "连接超时（可能端口被墙 / 节点不可达）") {
		t.Error("expected NoAnswer hint to skip fallback on non-UDP node")
	}
	if !r.shouldSkipFallbackProbe("trojan", "dead.example.net.:8443", "连接被拒绝（服务端未监听该端口）") {
		t.Error("expected Unreachable hint to skip fallback on non-UDP node")
	}
	if r.shouldSkipFallbackProbe("hysteria2", "dead.example.net:443", "连接超时（可能端口被墙 / 节点不可达）") {
		t.Error("UDP node must not skip fallback from TCP preflight hint")
	}
	if r.shouldSkipFallbackProbe("vless", "dead.example.net:443", "探测地址返回 HTTP 503") {
		t.Error("HTTP status from probe URL proves tunnel works; must not skip fallback")
	}
	if !r.shouldSkipFallbackProbe("hysteria2", "ok.example.net:443", "认证失败（密码 / UUID 错误）") {
		t.Error("proxy auth failure must still skip fallback")
	}
	if r.shouldSkipFallbackProbe("vless", "ok.example.net:443", "连接超时（可能端口被墙 / 节点不可达）") {
		t.Error("host without hint must keep fallback probe")
	}
}

func TestP6DetectLandingGeoPerSourceTimeoutAndTotalBudget(t *testing.T) {
	r := NewRunner(config.DefaultConfig())
	var hits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		n := hits.Add(1)
		if n == 1 {
			<-req.Context().Done()
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ip=203.0.113.10\nloc=JP\n"))
	}))
	defer srv.Close()
	pClient := tlsClientForGeoTest(t, srv)

	start := time.Now()
	ip, cc := r.detectLandingGeo(context.Background(), pClient)
	elapsed := time.Since(start)
	if ip != "203.0.113.10" || cc != "JP" {
		t.Fatalf("detectLandingGeo = (%q, %q), want (203.0.113.10, JP)", ip, cc)
	}
	if elapsed < 3500*time.Millisecond || elapsed > 6000*time.Millisecond {
		t.Fatalf("expected ~4s failover to second source, got %v", elapsed)
	}

	// 验证父 context 提前取消会立即中止
	cancelCtx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	hangSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		<-req.Context().Done()
	}))
	defer hangSrv.Close()
	pHang := tlsClientForGeoTest(t, hangSrv)

	start = time.Now()
	ip2, cc2 := r.detectLandingGeo(cancelCtx, pHang)
	if ip2 != "" || cc2 != "" {
		t.Fatalf("canceled detectLandingGeo = (%q, %q), want empty", ip2, cc2)
	}
	if time.Since(start) > time.Second {
		t.Fatalf("canceled detectLandingGeo did not abort promptly: %v", time.Since(start))
	}
}

func TestP6HeavySemSkipsDeadAndExcludesQueueWait(t *testing.T) {
	// 1. 填满 heavySem 后，死节点冷启动失败仍能立刻返回，不被存活重阶段阻塞。
	cfg := config.DefaultConfig()
	cfg.Network.Concurrent = 2
	cfg.Latency.TimeoutMS = 300
	cfg.Latency.PingCount = 3
	cfg.SpeedTest.Enabled = false
	cfg.SpeedTest.SkipIfDead = true
	cfg.Unlock.Enabled = false
	cfg.Advanced.Retry.Enabled = false

	deadTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	// 这个用例验证「真正无法建立连接」的死节点不会被重阶段阻塞。
	// HTTP 500 已是已收到的目标响应，属于 B3 的独立证据路径，不能再用它
	// 构造“未连通”的场景；关闭监听后，代理的 CONNECT 才会失败。
	deadTarget.Close()
	cfg.Latency.ProbeURL = deadTarget.URL + "/primary"
	cfg.Latency.FallbackProbeURL = deadTarget.URL + "/fallback"

	pHost, pPort := startLocalHTTPProxy(t)
	runner := NewRunner(cfg)
	for range cap(runner.heavySem) {
		runner.heavySem <- struct{}{}
	}
	deadEntry := parser.NodeEntry{
		Index:  1,
		Name:   "死节点快速排空",
		Type:   "http",
		Server: pHost + ":" + strconv.Itoa(pPort),
		RawConfig: map[string]any{
			"name":   "死节点快速排空",
			"type":   "http",
			"server": pHost,
			"port":   pPort,
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	start := time.Now()
	rep := runner.testSingleNodeSafely(ctx, deadEntry)
	if ctx.Err() != nil {
		t.Fatalf("dead-node semaphore check reached its test deadline: %v", ctx.Err())
	}
	if rep.Alive {
		t.Fatalf("expected dead report, got %+v", rep)
	}
	if time.Since(start) > 1500*time.Millisecond {
		t.Fatalf("dead node blocked on heavySem: elapsed=%v", time.Since(start))
	}

	// 2. 存活节点等待 heavySem 的排队时间不计入单节点预算（node_timeout_sec=1）。
	liveTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer liveTarget.Close()
	cfg.Latency.ProbeURL = liveTarget.URL + "/ok"
	cfg.Latency.FallbackProbeURL = liveTarget.URL + "/ok"
	cfg.Network.NodeTimeoutSec = 1
	cfg.Latency.PingCount = 3
	runner2 := NewRunner(cfg)
	for range cap(runner2.heavySem) {
		runner2.heavySem <- struct{}{}
	}
	go func() {
		time.Sleep(650 * time.Millisecond)
		<-runner2.heavySem
	}()
	liveEntry := parser.NodeEntry{
		Index:  2,
		Name:   "排队不耗预算节点",
		Type:   "http",
		Server: pHost + ":" + strconv.Itoa(pPort),
		RawConfig: map[string]any{
			"name":   "排队不耗预算节点",
			"type":   "http",
			"server": pHost,
			"port":   pPort,
		},
	}
	ctx2, cancel2 := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel2()
	rep2 := runner2.testSingleNodeSafely(ctx2, liveEntry)
	if ctx2.Err() != nil {
		t.Fatalf("queue-wait check reached its test deadline: %v", ctx2.Err())
	}
	if !rep2.Alive || rep2.P95Samples != 3 || rep2.Truncated {
		t.Fatalf("queue wait ate node budget or failed: alive=%v samples=%d truncated=%v err=%q", rep2.Alive, rep2.P95Samples, rep2.Truncated, rep2.ErrorMsg)
	}
}
