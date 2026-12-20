package tester

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/antryx/nodechecker/internal/config"
	"github.com/antryx/nodechecker/internal/parser"
	"github.com/antryx/nodechecker/internal/proxyclient"
	"github.com/antryx/nodechecker/internal/unlock"
)

// isLoopbackTestHost keeps the test-only forwarding proxies from becoming an
// accidental public-network client when a test exercises landing-geo or unlock
// stages with hard-coded public URLs.
func isLoopbackTestHost(hostport string) bool {
	host, _, err := net.SplitHostPort(hostport)
	if err != nil {
		host = hostport
	}
	host = strings.Trim(strings.TrimSpace(host), "[]")
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func TestLoopbackTestHostPolicy(t *testing.T) {
	for _, tc := range []struct {
		host string
		want bool
	}{
		{"127.0.0.1:8080", true}, {"[::1]:443", true}, {"localhost:80", true},
		{"example.com:443", false}, {"192.0.2.1:80", false}, {"", false},
	} {
		if got := isLoopbackTestHost(tc.host); got != tc.want {
			t.Errorf("isLoopbackTestHost(%q) = %v, want %v", tc.host, got, tc.want)
		}
	}
}

// startLocalHTTPProxy 启动一个标准本地 HTTP CONNECT / 转发代理用于端到端验收 Mihomo 代理隧道与测速管线
func startLocalHTTPProxy(t *testing.T) (host string, port int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen proxy: %v", err)
	}

	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodConnect {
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

			targetHost := r.URL.Host
			if targetHost == "" {
				targetHost = r.Host
			}
			if !isLoopbackTestHost(targetHost) {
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

func TestRunAllReportsCancelledQueuedNodesToProgress(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Network.Concurrent = 3
	runner := &Runner{cfg: cfg}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	entries := []parser.NodeEntry{{Index: 1, Name: "one"}, {Index: 2, Name: "two"}, {Index: 3, Name: "three"}}
	var progressCount atomic.Int32
	reports := runner.RunAll(ctx, entries, func(done, total int, report NodeReport) {
		if done < 1 || done > total || total != len(entries) {
			t.Errorf("invalid progress = %d/%d", done, total)
		}
		progressCount.Add(1)
	})

	if len(reports) != len(entries) || int(progressCount.Load()) != len(entries) {
		t.Fatalf("reports=%d progress callbacks=%d, want %d each", len(reports), progressCount.Load(), len(entries))
	}
	for i, report := range reports {
		if report.FailureKind != "cancelled" || report.ErrorMsg != "任务已取消" {
			t.Errorf("report %d = %+v, want cancelled", i, report)
		}
	}
}

func TestEndToEndRunnerStrictCountAndMetrics(t *testing.T) {
	// 1. 启动本地模拟探测目标与 4MB 测速载荷服务
	payload := bytes.Repeat([]byte("A"), 4*1024*1024)
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/generate_204":
			w.WriteHeader(http.StatusNoContent)
		case "/down":
			w.Header().Set("Content-Type", "application/octet-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(payload)
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer targetSrv.Close()

	// 2. 启动真实本地 HTTP 代理节点
	pHost, pPort := startLocalHTTPProxy(t)

	cfg := config.DefaultConfig()
	cfg.Latency.ProbeURL = targetSrv.URL + "/generate_204"
	cfg.Latency.FallbackProbeURL = targetSrv.URL + "/generate_204"
	cfg.Latency.PingCount = 20
	cfg.Latency.TimeoutMS = 1500
	cfg.SpeedTest.Enabled = true
	cfg.SpeedTest.DownloadURL = targetSrv.URL + "/down"
	cfg.SpeedTest.FallbackURLs = nil
	cfg.SpeedTest.DownloadMB = 4
	cfg.SpeedTest.TimeoutSec = 5
	cfg.Unlock.Enabled = false // 单元测试环境聚焦验证代理隧道、TTFB/分位数/带宽与 1:1 严格行保序

	entries := []parser.NodeEntry{
		{
			Index:  1,
			Name:   "套餐到期：长期有效",
			Type:   "ss",
			Server: "127.0.0.1:1",
			RawConfig: map[string]any{
				"name":     "套餐到期：长期有效",
				"type":     "ss",
				"server":   "127.0.0.1",
				"port":     1,
				"cipher":   "aes-256-gcm",
				"password": "dead",
			},
		},
		{
			Index:  2,
			Name:   "本地可用HTTP代理01",
			Type:   "http",
			Server: pHost + ":" + strconv.Itoa(pPort),
			RawConfig: map[string]any{
				"name":   "本地可用HTTP代理01",
				"type":   "http",
				"server": pHost,
				"port":   pPort,
			},
		},
		{
			Index:      3,
			Name:       "损坏节点占位行",
			Type:       "vmess",
			ParseError: "模拟损坏链接",
		},
	}

	runner := NewRunner(cfg)
	reports := runner.RunAll(context.Background(), entries, nil)

	if len(reports) != 3 {
		t.Fatalf("expected exact 3 reports for 3 input entries, got %d", len(reports))
	}

	// 第 1 行：不可达信息节点
	if reports[0].Alive || reports[0].Name != "套餐到期：长期有效" {
		t.Errorf("unexpected dead node report[0]: %+v", reports[0])
	}

	// 第 2 行：真实可用代理节点
	if !reports[1].Alive {
		t.Fatalf("expected live proxy report[1] to be Alive, got error: %s", reports[1].ErrorMsg)
	}
	if reports[1].TTFBMs <= 0 || reports[1].P95Ms <= 0 {
		t.Errorf("expected positive latency metrics on live proxy, got %+v", reports[1])
	}
	if reports[1].BandwidthMBps <= 0 {
		t.Errorf("expected positive download bandwidth MB/s on local proxy, got %.2f", reports[1].BandwidthMBps)
	}

	// 第 3 行：解析损坏节点仍占一行
	if reports[2].Alive || reports[2].Name != "损坏节点占位行" {
		t.Errorf("unexpected broken node report[2]: %+v", reports[2])
	}
}

// TestFailureKindAssignment 验证：失败分类与重测记录字段
func TestRegionAssignmentAndFailureKind(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer target.Close()
	pHost, pPort := startLocalHTTPProxy(t)

	cfg := config.DefaultConfig()
	cfg.Latency.ProbeURL = target.URL + "/generate_204"
	cfg.Latency.FallbackProbeURL = target.URL + "/generate_204"
	cfg.Latency.PingCount = 3
	cfg.Latency.TimeoutMS = 1200
	cfg.SpeedTest.Enabled = false
	cfg.Unlock.Enabled = false
	cfg.Network.Concurrent = 2

	entries := []parser.NodeEntry{
		{
			Index:  1,
			Name:   "🇭🇰 香港01",
			Type:   "http",
			Server: pHost + ":" + strconv.Itoa(pPort),
			RawConfig: map[string]any{
				"name":   "🇭🇰 香港01",
				"type":   "http",
				"server": pHost,
				"port":   pPort,
			},
		},
		{
			Index:  2,
			Name:   "日本东京02",
			Type:   "http",
			Server: "127.0.0.1:9",
			RawConfig: map[string]any{
				"name":   "日本东京02",
				"type":   "http",
				"server": "127.0.0.1",
				"port":   9,
			},
		},
		{
			Index:      3,
			Name:       "损坏节点",
			Type:       "vmess",
			ParseError: "链接损坏",
		},
	}

	runner := NewRunner(cfg)
	reports := runner.RunAll(context.Background(), entries, nil)
	if len(reports) != 3 {
		t.Fatalf("expected 3 reports, got %d", len(reports))
	}

	if reports[2].FailureKind != "parse" {
		t.Errorf("损坏节点失败分类应为 parse，实际 %q", reports[2].FailureKind)
	}
	if reports[1].FailureKind != "network" {
		t.Errorf("不可达节点失败分类应为 network，实际 %q", reports[1].FailureKind)
	}
	if reports[1].ErrorMsg == "" {
		t.Error("失败节点应保留可读的失败原因")
	}
	if reports[0].Attempts < 1 {
		t.Errorf("Attempts 至少为 1，实际 %d", reports[0].Attempts)
	}
}

// TestRetryZeroSpeed 验证：带宽为 0 时按配置触发一次自动重测，并保留最终结果
func TestRetryZeroSpeed(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/down") {
			// 返回 0 字节，制造带宽为 0 的场景
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer target.Close()
	pHost, pPort := startLocalHTTPProxy(t)

	cfg := config.DefaultConfig()
	cfg.Latency.ProbeURL = target.URL + "/generate_204"
	cfg.Latency.FallbackProbeURL = target.URL + "/generate_204"
	cfg.Latency.PingCount = 3
	cfg.Latency.TimeoutMS = 1200
	cfg.SpeedTest.Enabled = true
	cfg.SpeedTest.DownloadURL = target.URL + "/down"
	cfg.SpeedTest.FallbackURLs = nil
	cfg.SpeedTest.DownloadMB = 1
	cfg.SpeedTest.TimeoutSec = 2
	cfg.Unlock.Enabled = false
	cfg.Advanced.Retry.Enabled = true
	cfg.Advanced.Retry.RetryDead = false
	cfg.Advanced.Retry.RetryZeroSpeed = true
	cfg.Advanced.Retry.MaxAttempts = 2

	entries := []parser.NodeEntry{{
		Index:  1,
		Name:   "零带宽节点",
		Type:   "http",
		Server: pHost + ":" + strconv.Itoa(pPort),
		RawConfig: map[string]any{
			"name":   "零带宽节点",
			"type":   "http",
			"server": pHost,
			"port":   pPort,
		},
	}}

	runner := NewRunner(cfg)
	reports := runner.RunAll(context.Background(), entries, nil)
	if len(reports) != 1 {
		t.Fatalf("1:1 断言失败，expected 1 report, got %d", len(reports))
	}
	r := reports[0]
	if !r.Alive {
		t.Fatalf("节点应可用, got error: %s", r.ErrorMsg)
	}
	if r.BandwidthMBps != 0 {
		t.Errorf("测试端点未返回数据，带宽应为 0，实际 %.2f", r.BandwidthMBps)
	}
	if !r.Retried || r.Attempts != 2 {
		t.Errorf("应触发一次自动重测（Retried=true, Attempts=2），实际 Retried=%v Attempts=%d reason=%q",
			r.Retried, r.Attempts, r.RetryReason)
	}
	if r.RetryReason != "带宽为 0" {
		t.Errorf("重测原因应为「带宽为 0」，实际 %q", r.RetryReason)
	}
}

// TestRetryDisabledNoExtraAttempt 验证：关闭重测后不会产生额外尝试
func TestRetryDisabledNoExtraAttempt(t *testing.T) {
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer target.Close()

	cfg := config.DefaultConfig()
	cfg.Latency.ProbeURL = target.URL + "/generate_204"
	cfg.Latency.FallbackProbeURL = target.URL + "/generate_204"
	cfg.Latency.PingCount = 2
	cfg.Latency.TimeoutMS = 800
	cfg.SpeedTest.Enabled = false
	cfg.Unlock.Enabled = false
	cfg.Advanced.Retry.Enabled = false

	entries := []parser.NodeEntry{{
		Index:      1,
		Name:       "不可达03",
		Type:       "http",
		Server:     "127.0.0.1:9",
		RawConfig:  map[string]any{"name": "不可达03", "type": "http", "server": "127.0.0.1", "port": 9},
		ParseError: "",
	}}

	runner := NewRunner(cfg)
	reports := runner.RunAll(context.Background(), entries, nil)
	if reports[0].Retried {
		t.Error("关闭重测后不应标记 Retried")
	}
	if reports[0].Attempts != 1 {
		t.Errorf("关闭重测后尝试次数应为 1，实际 %d", reports[0].Attempts)
	}
}

func TestProbeHTTPStatus(t *testing.T) {
	for _, tc := range []struct {
		code int
		want bool
	}{{204, true}, {200, true}, {403, false}, {429, false}, {500, false}} {
		t.Run(strconv.Itoa(tc.code), func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(tc.code) }))
			defer srv.Close()
			_, ok, reason := probeHTTPOnceDetail(context.Background(), srv.Client(), srv.URL, time.Second, true)
			if ok != tc.want {
				t.Fatalf("status %d: ok=%v, reason=%q", tc.code, ok, reason)
			}
		})
	}
}

func TestProbeDoesNotFollowRedirectToLogin(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/probe" {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()
	_, ok, _ := probeHTTPOnceDetail(context.Background(), srv.Client(), srv.URL+"/probe", time.Second, true)
	if ok {
		t.Fatal("redirect to login counted as success")
	}
}

func TestCancelDuringRetryPreservesFirstResult(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Advanced.Retry.Enabled = true
	cfg.Advanced.Retry.RetryDead = true
	cfg.Advanced.Retry.MaxAttempts = 2
	runner := NewRunner(cfg)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	time.AfterFunc(100*time.Millisecond, cancel)
	entry := parser.NodeEntry{Index: 1, Name: "dead", RawConfig: map[string]any{"name": "dead", "type": "http", "server": "127.0.0.1", "port": 9}}
	rep := runner.testSingleNode(ctx, entry)
	// 退避期间被取消时未真正发起第 2 次尝试，应保留首次失败结果且 Retried=false。
	if rep.FailureKind != "network" || rep.ErrorMsg == "" || rep.Retried || rep.Attempts != 1 {
		t.Fatalf("previous report lost or retry misreported: %+v", rep)
	}
}

// countConn 模拟代理底层字节计数，包含 HTTP 头和响应体。
type countConn struct {
	net.Conn
	n *atomic.Uint64
}

func (c *countConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	c.n.Add(uint64(n))
	return n, err
}
func TestSpeedRequiresResponseBody(t *testing.T) {
	for _, tc := range []struct {
		name string
		size int
		want bool
	}{
		{"headers-only", 0, false}, {"small-body", 1024, false}, {"sufficient-body", 64 * 1024, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("X-Large-Header", strings.Repeat("a", 40*1024))
				_, _ = w.Write(make([]byte, tc.size))
			}))
			defer srv.Close()
			pc := &proxyclient.Client{}
			pc.Transport = &http.Transport{DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				var d net.Dialer
				conn, err := d.DialContext(ctx, network, addr)
				if err != nil {
					return nil, err
				}
				return &countConn{Conn: conn, n: &pc.BytesRead}, nil
			}}
			defer pc.Transport.CloseIdleConnections()
			res := (&Runner{}).tryDownloadStreamsDetailed(context.Background(), pc, srv.URL, 1024*1024, 1, 5*time.Second, 0)
			got, ok := res.mbps, res.ok
			if ok != tc.want || (got > 0) != tc.want {
				t.Fatalf("speed=%v ok=%v want=%v raw=%d", got, ok, tc.want, pc.BytesRead.Load())
			}
		})
	}
}

func TestDownloadStreamBudget(t *testing.T) {
	for _, tc := range []struct {
		size    int64
		streams int
	}{{1024 * 1024, 2}, {1024 * 1024, 3}, {20 * 1024 * 1024, 4}, {1, 20}} {
		streams, per := downloadStreamBudget(tc.size, tc.streams)
		if streams < 1 || per < 1 || int64(streams)*per > tc.size {
			t.Errorf("size=%d streams=%d -> %d * %d", tc.size, tc.streams, streams, per)
		}
	}
}

func TestLandingGeoUsesHTTPSFallback(t *testing.T) {
	var seen atomic.Bool
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host == "ipwho.is" {
			seen.Store(true)
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"success":true,"ip":"203.0.113.7","country_code":"JP"}`))
			return
		}
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
	}}
	defer tr.CloseIdleConnections()
	p := &proxyclient.Client{Transport: tr}
	ip, country := (&Runner{}).detectLandingGeo(context.Background(), p)
	if !seen.Load() || ip != "203.0.113.7" || country != "JP" {
		t.Fatalf("fallback seen=%v ip=%q country=%q", seen.Load(), ip, country)
	}
}

func TestParseFailureDoesNotRetry(t *testing.T) {
	c := config.DefaultConfig()
	c.Advanced.Retry.Enabled = true
	c.Advanced.Retry.RetryDead = true
	c.Advanced.Retry.MaxAttempts = 3
	r := NewRunner(c).testSingleNode(context.Background(), parser.NodeEntry{Index: 1, Name: "broken", ParseError: "invalid"})
	if r.FailureKind != "parse" || r.ErrorMsg != "invalid" || r.Attempts != 1 || r.Retried || r.RetryReason != "" {
		t.Fatalf("unexpected result: %+v", r)
	}
}

func TestClassifyAndSanitizeRequestError(t *testing.T) {
	dnsErr := &url.Error{Op: "Get", URL: "https://cp.cloudflare.com/generate_204", Err: errors.New("secret.node.example:443 connect error: dns resolve failed: couldn't find ip")}
	if _, got := classifyRequestError(dnsErr); got != "域名解析失败（DNS 无结果）" {
		t.Fatalf("dns error = %q", got)
	}

	statusErr := &url.Error{Op: "Get", URL: "https://cp.cloudflare.com/generate_204", Err: errors.New("146.75.57.238:443 connect error: unexpected status: 503 Service Unavailable")}
	_, classified := classifyRequestError(statusErr)
	if strings.Contains(classified, "cp.cloudflare.com") {
		t.Fatalf("probe URL should be unwrapped from fallback error: %q", classified)
	}
	masked := sanitizeServerFromError(classified, "146.75.57.238:443")
	if strings.Contains(masked, "146.75.57.238") || !strings.Contains(masked, "503 Service Unavailable") {
		t.Fatalf("unexpected masked error = %q", masked)
	}
}

func TestNewRunnerHandlesZeroConcurrency(t *testing.T) {
	c := config.DefaultConfig()
	c.Network.Concurrent = 0
	c.Network.SpeedConcurrent = 0
	r := NewRunner(c)
	if cap(r.speedSem) < 1 {
		t.Fatalf("speedSem capacity = %d, want >= 1", cap(r.speedSem))
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	reports := r.RunAll(ctx, []parser.NodeEntry{{Index: 1, Name: "n"}}, nil)
	if len(reports) != 1 || reports[0].FailureKind != "cancelled" {
		t.Fatalf("unexpected reports: %+v", reports)
	}
}

func TestMergeUnlockResultsBackfillsWeakEntries(t *testing.T) {
	dst := map[string]unlock.Result{
		"netflix":     {Status: unlock.StatusUnlocked, Region: "US"},
		"claude":      {Status: unlock.StatusError, Reason: "challenge"},
		"ip_native":   {RawValue: "未知"},
		"ip_anon":     {RawValue: "未核全"},
		"chatgpt_web": {Status: unlock.StatusLocked},
	}
	// 强结论不覆盖；弱结论/缺失项按 src 强结论回填；仍弱的项不写入
	src := map[string]unlock.Result{
		"netflix":   {Status: unlock.StatusLocked},
		"claude":    {Status: unlock.StatusUnlocked, Region: "US"},
		"ip_native": {RawValue: "原生"},
		"ip_anon":   {RawValue: "无"},
		"disney":    {Status: unlock.StatusError},
	}
	mergeUnlockResults(dst, src)
	if dst["netflix"].Status != unlock.StatusUnlocked {
		t.Fatalf("strong result overwritten: %+v", dst["netflix"])
	}
	if dst["claude"].Status != unlock.StatusUnlocked || dst["ip_native"].RawValue != "原生" || dst["ip_anon"].RawValue != "无" {
		t.Fatalf("expected weak/missing entries to backfill: %+v", dst)
	}
	if _, ok := dst["disney"]; ok {
		t.Fatalf("weak src entry should not be added: %+v", dst["disney"])
	}
}
