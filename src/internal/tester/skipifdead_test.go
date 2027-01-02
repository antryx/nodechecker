package tester

import (
	"context"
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

// skipIfDeadConfig 构造一个「节点确定不可达」的最小配置。
//
// 所有出站地址都指向同一台毒化代理，由代理统一回 502：
//   - 延迟探测非 2xx ⇒ Alive=false，且不需要等待超时；
//   - 落地识别 / IP 情报 / 测速即使继续执行，也拿不到任何真实数据；
//   - 关闭重试，避免死节点按「瞬态失败重测」规则重复两轮，让 Attempts 断言稳定。
func skipIfDeadConfig(skipIfDead bool) *config.Config {
	cfg := config.DefaultConfig()
	cfg.Network.Concurrent = 1
	cfg.Latency.Enabled = true
	cfg.Latency.ProbeURL = "http://probe.invalid/generate_204"
	cfg.Latency.FallbackProbeURL = "http://probe.invalid/generate_204"
	cfg.Latency.TimeoutMS = 1500
	cfg.SpeedTest.Enabled = true
	cfg.SpeedTest.DownloadURL = "http://speed.invalid/down"
	cfg.SpeedTest.FallbackURLs = nil
	cfg.SpeedTest.DownloadMB = 1
	cfg.SpeedTest.TimeoutSec = 2
	cfg.SpeedTest.SkipIfDead = skipIfDead
	cfg.Unlock.Enabled = true
	cfg.Unlock.Platforms = []string{"ip_native"}
	cfg.Unlock.TimeoutSec = 2
	cfg.Unlock.Retries = 0
	cfg.Advanced.Retry.Enabled = false
	return cfg
}

// startPoisonProxy 启动一个「毒化」本地代理：对任何目标（CONNECT 隧道与普通
// 请求）都立即返回 502 并断开，绝不转发到真实网络。
//
// 为什么不能用 startLocalHTTPProxy：它会真的把请求转发出去，于是
// detectLandingGeo 会打到真实 Cloudflare trace 拿到真实国家（把死节点标成
// Alive=true），情报请求也会真的打到外部数据源并拿到真实结论。整个用例就变成
// 「依赖外网的假通过/假失败」，还会污染 CI 网络。
//
// 用 502 而不是挂起：探测对非 2xx 立即判失败，用例是确定性的、不等待超时。
type poisonProxyStats struct {
	hits      atomic.Int32
	speedHits atomic.Int32
}

func startPoisonProxyStats(t *testing.T) (host string, port int, stats *poisonProxyStats) {
	t.Helper()
	stats = &poisonProxyStats{}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen poison proxy: %v", err)
	}
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			stats.hits.Add(1)
			target := r.Host
			if r.URL.Host != "" {
				target = r.URL.Host
			}
			if strings.Contains(strings.ToLower(target), "speed.invalid") {
				stats.speedHits.Add(1)
			}
			if r.Method == http.MethodConnect {
				// 拒绝建隧道：客户端会立刻看到 502 而不是挂住
				w.WriteHeader(http.StatusBadGateway)
				if hj, ok := w.(http.Hijacker); ok {
					if conn, _, err := hj.Hijack(); err == nil {
						_, _ = conn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
						_ = conn.Close()
					}
				}
				return
			}
			w.WriteHeader(http.StatusBadGateway)
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	addr := ln.Addr().(*net.TCPAddr)
	return "127.0.0.1", addr.Port, stats
}

func startPoisonProxy(t *testing.T) (host string, port int, hits *atomic.Int32) {
	t.Helper()
	host, port, stats := startPoisonProxyStats(t)
	return host, port, &stats.hits
}

// startAlwaysOKProxy 启动一个「全放行」本地代理：任何 CONNECT 与普通请求
// 都视为成功（204）。用于构造「节点存活」的确定性场景：
//   - CONNECT 直接回 200 并立即关闭，不真正建隧道；
//   - 普通请求回 204，于是延迟探测与落地识别都能立刻成功。
//
// 不真正转发，所以既快（毫秒级）又不依赖外网。
func startAlwaysOKProxy(t *testing.T) (host string, port int) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen always-ok proxy: %v", err)
	}
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodConnect {
				hj, ok := w.(http.Hijacker)
				if !ok {
					w.WriteHeader(http.StatusOK)
					return
				}
				conn, brw, err := hj.Hijack()
				if err != nil {
					return
				}
				defer conn.Close()
				_, _ = conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))
				// 建好隧道后必须继续扮演「目标服务器」：读掉请求头，
				// 回一个 204 再关闭。若建完隧道立刻 Close，客户端会在
				// 发出请求前就看到对端关闭，被判成「协议或密码不匹配」。
				_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
				for {
					req, reqErr := http.ReadRequest(brw.Reader)
					if reqErr != nil {
						return
					}
					_, _ = io.Copy(io.Discard, io.LimitReader(req.Body, 1<<20))
					_ = req.Body.Close()
					_, _ = conn.Write([]byte("HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: keep-alive\r\n\r\n"))
				}
			}
			w.WriteHeader(http.StatusNoContent)
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	addr := ln.Addr().(*net.TCPAddr)
	return "127.0.0.1", addr.Port
}

// deadTestEntry 指向一个本地 HTTP 代理端点的节点条目。
func deadTestEntry(host string, port int) parser.NodeEntry {
	return parser.NodeEntry{
		Index:  1,
		Name:   "不可达节点",
		Type:   "http",
		Server: host + ":" + strconv.Itoa(port),
		RawConfig: map[string]any{
			"name":   "不可达节点",
			"type":   "http",
			"server": host,
			"port":   port,
		},
	}
}

func TestSkipGeoSkipsBasicGeoButKeepsConnectivity(t *testing.T) {
	for _, skip := range []bool{false, true} {
		t.Run(strconv.FormatBool(skip), func(t *testing.T) {
			var geo, probe atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodConnect {
					if strings.Contains(r.Host, "cloudflare") || strings.Contains(r.Host, "ip.sb") || strings.Contains(r.Host, "ipwho") {
						geo.Add(1)
					}
					if strings.Contains(r.Host, "probe.invalid") {
						probe.Add(1)
						conn, rw, err := w.(http.Hijacker).Hijack()
						if err == nil {
							_, _ = rw.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n")
							_ = rw.Flush()
							_, _ = http.ReadRequest(rw.Reader)
							_, _ = rw.WriteString("HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
							_ = rw.Flush()
							_ = conn.Close()
						}
						return
					}
					w.WriteHeader(http.StatusBadGateway)
					return
				}
				if strings.Contains(r.Host, "probe.invalid") {
					probe.Add(1)
					w.WriteHeader(http.StatusNoContent)
					return
				}
				w.WriteHeader(http.StatusBadGateway)
			}))
			defer srv.Close()
			addr := srv.Listener.Addr().(*net.TCPAddr)
			cfg := config.DefaultConfig()
			cfg.Network.SkipGeo = skip
			cfg.Latency.Enabled = false
			cfg.Latency.ProbeURL = "http://probe.invalid/generate_204"
			cfg.Latency.FallbackProbeURL = cfg.Latency.ProbeURL
			cfg.SpeedTest.Enabled = false
			cfg.SpeedTest.SkipIfDead = true
			cfg.Unlock.Enabled = false
			cfg.Advanced.Retry.Enabled = false
			rep := NewRunner(cfg).testSingleNode(context.Background(), deadTestEntry("127.0.0.1", addr.Port))
			if !rep.Alive || probe.Load() != 1 {
				t.Fatalf("skip=%v alive=%v probe=%d geo=%d", skip, rep.Alive, probe.Load(), geo.Load())
			}
			if skip && geo.Load() != 0 {
				t.Fatalf("-no-geo still contacted basic geo: %d", geo.Load())
			}
			if !skip && geo.Load() == 0 {
				t.Fatal("default must contact basic geo endpoints")
			}
			if rep.LandingIP != "" || rep.Region != "-" {
				t.Fatalf("unexpected geo: %+v", rep)
			}
		})
	}
}

// TestSkipIfDeadTrueReturnsAfterLatencyStage 覆盖 SkipIfDead=true（默认）的分支：
// 死节点在延迟采样后立即返回，不进入落地识别 / IP 情报 / 测速阶段，
// 且情报结果为空（CSV 因此写 -，而不是把「没测」误报成测过）。
func TestSkipIfDeadTrueReturnsAfterLatencyStage(t *testing.T) {
	pHost, pPort, _ := startPoisonProxy(t)
	cfg := skipIfDeadConfig(true)

	rep := NewRunner(cfg).testSingleNode(context.Background(), deadTestEntry(pHost, pPort))

	if rep.Alive {
		t.Fatalf("502 目标必须判为不可达，got Alive=true region=%q", rep.Region)
	}
	if rep.FailureKind != "network" {
		t.Fatalf("FailureKind = %q, want network", rep.FailureKind)
	}
	if rep.Region != "-" {
		t.Fatalf("死节点 Region 应为 \"-\"，got %q", rep.Region)
	}
	// 关键：跳过后续阶段 ⇒ 没有任何情报结果 ⇒ CSV 输出 "-"
	if len(rep.Unlocks) != 0 {
		t.Fatalf("SkipIfDead=true 时死节点必须跳过 IP 情报检测，却拿到 %d 项结果: %v", len(rep.Unlocks), rep.Unlocks)
	}
	if rep.BandwidthMBps != 0 {
		t.Fatalf("SkipIfDead=true 时死节点必须跳过测速，带宽应为 0，got %.2f", rep.BandwidthMBps)
	}
	if rep.Attempts != 1 || rep.Retried {
		t.Fatalf("已关闭重测，应只尝试 1 次：attempts=%d retried=%v", rep.Attempts, rep.Retried)
	}
}

// TestSkipIfDeadFalseStillProbesUnlockAndSpeed 覆盖 SkipIfDead=false 的分支：
// 这是唯一「死节点仍会继续发请求」的路径，此前完全没有测试。
//
// 断言重点不是「能不能拿到情报」（代理恒 502，当然拿不到），而是：
//  1. 情报阶段确实被执行了（拿到结果条目），而不是像 true 分支那样空手返回；
//  2. 拿到的那条结果绝不能带任何确定的标签 —— 探测失败必须落成 unknown / skipped，
//     否则就会把「节点连不上」误报成「这个出口 IP 有问题」，破坏 README 承诺的「- 只代表没测」。
func TestSkipIfDeadFalseStillProbesUnlockAndSpeed(t *testing.T) {
	pHost, pPort, stats := startPoisonProxyStats(t)
	cfg := skipIfDeadConfig(false)

	rep := NewRunner(cfg).testSingleNode(context.Background(), deadTestEntry(pHost, pPort))

	res, ok := rep.Unlocks["ip_native"]
	if !ok {
		t.Fatalf("SkipIfDead=false 时应继续执行 IP 情报检测，却没有 ip_native 结果；Unlocks=%v", rep.Unlocks)
	}
	// 唯一允许的「值」是占位符 -：既不能有标签词，也不能出现 √ / × 这类确定性符号。
	if cell := res.FormatCell(); cell != "-" {
		t.Fatalf("节点不可达时情报单元格必须为 -，got %q（result=%+v）", cell, res)
	}
	switch res.Status {
	case unlock.StatusError, unlock.StatusSkipped:
		// 期望：unknown 或 skipped
	default:
		t.Fatalf("不可达节点的情报结果应为 unknown/skipped，got status=%v result=%+v", res.Status, res)
	}
	if rep.BandwidthMBps != 0 {
		t.Fatalf("代理恒 502，带宽必须为 0，got %.2f", rep.BandwidthMBps)
	}
	// A total request count cannot distinguish unlock from speed. Require a
	// request whose actual target is the configured speed endpoint as well.
	if n := stats.hits.Load(); n < 2 {
		t.Fatalf("SkipIfDead=false 时后续阶段都应发出请求，代理仅被请求 %d 次", n)
	}
	if n := stats.speedHits.Load(); n == 0 {
		t.Fatal("SkipIfDead=false did not issue a request to the configured speed endpoint")
	}
	if rep.Truncated {
		t.Fatalf("明确失败不应标记为预算截断，TruncatedStage=%q", rep.TruncatedStage)
	}
}

// TestSkipIfDeadFalseDoesNotFabricateUnlockSymbols 把上一条推到 CSV 层：
// 即使 false 分支拿到了条目，导出也必须还原成 "-"，
// 绝不能因为「请求发出去过」就写出任何看似测过的值。
func TestSkipIfDeadFalseDoesNotFabricateUnlockSymbols(t *testing.T) {
	pHost, pPort, _ := startPoisonProxy(t)
	cfg := skipIfDeadConfig(false)

	rep := NewRunner(cfg).testSingleNode(context.Background(), deadTestEntry(pHost, pPort))

	for id, res := range rep.Unlocks {
		cell := res.FormatCell()
		if cell != "-" {
			t.Fatalf("死节点平台 %s 的单元格必须是 \"-\"，got %q（status=%v reason=%q）",
				id, cell, res.Status, res.Reason)
		}
	}
}

// TestSkipIfDeadDoesNotAffectAliveNodes 反向守护：开关只能影响「死节点是否提前返回」，
// 不能改变活节点的流程（否则关掉它会让正常节点也少测东西）。
//
// 用一台「全放行」代理：任何 CONNECT 与请求都回 204，于是延迟探测成功、节点存活。
// 刻意不用 startLocalHTTPProxyOnlyFor —— 它会把非白名单目标挂起到超时，
// 而落地识别会打 Cloudflare / api.ip.sb / ipwho.is 三个域名，逐个挂起会让本用例
// 从毫秒级退化到分钟级。
func TestSkipIfDeadDoesNotAffectAliveNodes(t *testing.T) {
	pHost, pPort := startAlwaysOKProxy(t)

	for _, skip := range []bool{true, false} {
		cfg := skipIfDeadConfig(skip)
		cfg.Latency.ProbeURL = "http://probe.invalid/generate_204"
		cfg.Latency.FallbackProbeURL = "http://probe.invalid/generate_204"
		cfg.SpeedTest.Enabled = false // 只关心阶段推进，不测下载

		rep := NewRunner(cfg).testSingleNode(context.Background(), deadTestEntry(pHost, pPort))
		if !rep.Alive {
			t.Fatalf("skipIfDead=%v：204 目标应判为存活，got ErrorMsg=%q", skip, rep.ErrorMsg)
		}
		if rep.TTFBMs <= 0 {
			t.Fatalf("skipIfDead=%v：存活节点必须有 TTFB，got %.2f", skip, rep.TTFBMs)
		}
	}
}

// 确认测试用的本地代理监听地址确实可达，避免上面的用例因为环境问题假失败。
func TestPoisonProxyHarnessReachable(t *testing.T) {
	pHost, pPort, _ := startPoisonProxy(t)
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(pHost, strconv.Itoa(pPort)), 2*time.Second)
	if err != nil {
		t.Fatalf("毒化代理不可达（用例会假失败）: %v", err)
	}
	_ = conn.Close()
}
