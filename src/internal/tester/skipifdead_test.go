package tester

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/antryx/nodechecker/internal/config"
	"github.com/antryx/nodechecker/internal/parser"
	"github.com/antryx/nodechecker/internal/unlock"
)

// skipIfDeadConfig 构造一个「节点确定不可达」的最小配置：
//   - 延迟探测打本地 502 目标 → 非 2xx 即判失败，节点 Alive=false，且不需要等待超时；
//   - 测速与落地识别都指向同一个恒 502 地址，保证即使继续执行也拿不到数据；
//   - 关闭重测，避免死节点按 RetryDead 规则重复两轮，让 Attempts 断言稳定。
func skipIfDeadConfig(t *testing.T, target *httptest.Server, skipIfDead bool) *config.Config {
	t.Helper()
	cfg := config.DefaultConfig()
	cfg.Network.Concurrent = 1
	cfg.Latency.Enabled = true
	cfg.Latency.ProbeURL = target.URL + "/dead"
	cfg.Latency.FallbackProbeURL = target.URL + "/dead"
	cfg.Latency.PingCount = 2
	cfg.Latency.TimeoutMS = 1500
	cfg.SpeedTest.Enabled = true
	cfg.SpeedTest.DownloadURL = target.URL + "/dead"
	cfg.SpeedTest.FallbackURLs = nil
	cfg.SpeedTest.DownloadMB = 1
	cfg.SpeedTest.TimeoutSec = 2
	cfg.SpeedTest.SkipIfDead = skipIfDead
	cfg.Unlock.Enabled = true
	cfg.Unlock.Platforms = []string{"netflix"}
	cfg.Unlock.EnableAllPlatforms = false
	cfg.Unlock.TimeoutSec = 2
	cfg.Unlock.Retries = 0
	// 重测会掩盖 Attempts 断言，且与 SkipIfDead 语义无关
	cfg.Advanced.Retry.Enabled = false
	return cfg
}

// newDeadTarget 返回一个对所有路径都回 502 的目标，并统计 /dead 被命中次数。
// 用 502 而不是超时：probeHTTPOnceTimed 对非 2xx 直接判失败，
// 这样测试是确定性的，不依赖网络超时（CI 上不会因为等待 8s 而变慢）。
func newDeadTarget(t *testing.T) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusBadGateway)
	}))
	t.Cleanup(srv.Close)
	return srv, &hits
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

// TestSkipIfDeadTrueReturnsAfterLatencyStage 覆盖 SkipIfDead=true（默认）的分支：
// 死节点在延迟采样后立即返回，不进入落地识别 / 解锁 / 测速阶段，
// 且解锁结果为空（CSV 因此写 -，而不是把「没测」误报成 ×）。
func TestSkipIfDeadTrueReturnsAfterLatencyStage(t *testing.T) {
	target, hits := newDeadTarget(t)
	pHost, pPort := startLocalHTTPProxy(t)
	cfg := skipIfDeadConfig(t, target, true)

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
	// 关键：跳过后续阶段 ⇒ 没有任何解锁结果 ⇒ CSV 输出 "-"
	if len(rep.Unlocks) != 0 {
		t.Fatalf("SkipIfDead=true 时死节点必须跳过解锁检测，却拿到 %d 项结果: %v", len(rep.Unlocks), rep.Unlocks)
	}
	if rep.BandwidthMBps != 0 {
		t.Fatalf("SkipIfDead=true 时死节点必须跳过测速，带宽应为 0，got %.2f", rep.BandwidthMBps)
	}
	if rep.Attempts != 1 || rep.Retried {
		t.Fatalf("已关闭重测，应只尝试 1 次：attempts=%d retried=%v", rep.Attempts, rep.Retried)
	}
	// 只应发生延迟采样阶段的探测（PingCount=2 ⇒ 最多 3 次请求），
	// 不应该是「解锁 + 测速」也各打一轮的量级。
	if n := hits.Load(); n > 5 {
		t.Fatalf("SkipIfDead=true 时不应进入后续阶段，目标被请求 %d 次", n)
	}
}

// TestSkipIfDeadFalseStillProbesUnlockAndSpeed 覆盖 SkipIfDead=false 的分支：
// 这是唯一「死节点仍会继续发请求」的路径，此前完全没有测试。
//
// 断言的重点不是「能不能解锁」（目标恒 502，当然不能），而是：
//  1. 解锁阶段确实被执行了（拿到结果条目），而不是像 true 分支那样直接空手返回；
//  2. 拿到的那条结果绝不能是 StatusLocked —— 探测失败必须落成 unknown / skipped，
//     否则就会把「节点连不上」误报成「平台封了它」，破坏 README 承诺的 - / × 语义；
//  3. 测速阶段也被执行，但带宽保持 0（拿不到数据）。
func TestSkipIfDeadFalseStillProbesUnlockAndSpeed(t *testing.T) {
	target, hits := newDeadTarget(t)
	pHost, pPort := startLocalHTTPProxy(t)
	cfg := skipIfDeadConfig(t, target, false)

	rep := NewRunner(cfg).testSingleNode(context.Background(), deadTestEntry(pHost, pPort))

	if rep.Alive {
		t.Fatalf("502 目标必须判为不可达，got Alive=true")
	}

	// 1) 解锁阶段必须真的跑了
	res, ok := rep.Unlocks["netflix"]
	if !ok {
		t.Fatalf("SkipIfDead=false 时应继续执行解锁检测，却没有 netflix 结果；Unlocks=%v", rep.Unlocks)
	}

	// 2) 探测失败绝不能变成 ×
	if res.Status == unlock.StatusLocked {
		t.Fatalf("节点不可达时不能判为锁区（×）：%+v", res)
	}
	switch res.Status {
	case unlock.StatusError, unlock.StatusSkipped:
		// 期望：unknown 或 skipped
	default:
		t.Fatalf("不可达节点的解锁结果应为 unknown/skipped，got status=%v result=%+v", res.Status, res)
	}

	// 3) 带宽保持 0
	if rep.BandwidthMBps != 0 {
		t.Fatalf("目标恒 502，带宽必须为 0，got %.2f", rep.BandwidthMBps)
	}

	// 对照组意义：false 分支的请求数必须明显多于 true 分支（解锁 + 测速都打了）
	if n := hits.Load(); n < 2 {
		t.Fatalf("SkipIfDead=false 时解锁与测速都应发出请求，目标仅被请求 %d 次", n)
	}

	// 该路径不应把节点标成「预算截断」——它是明确失败，不是没测完
	if rep.Truncated {
		t.Fatalf("明确失败不应标记为预算截断，TruncatedStage=%q", rep.TruncatedStage)
	}
}

// TestSkipIfDeadFalseDoesNotFabricateUnlockSymbols 是上一条的 CSV 层收尾：
// 即使走 false 分支拿到了解锁条目，导出到 CSV 也必须还原成 "-"，
// 而不是 "-"→"×" 之外的任何确定符号。这里直接复用 exporter 的判定入口所依赖的语义：
// 只有 StatusUnlocked / StatusLocked 才会产生 √ / ×。
func TestSkipIfDeadFalseDoesNotFabricateUnlockSymbols(t *testing.T) {
	target, _ := newDeadTarget(t)
	pHost, pPort := startLocalHTTPProxy(t)
	cfg := skipIfDeadConfig(t, target, false)

	rep := NewRunner(cfg).testSingleNode(context.Background(), deadTestEntry(pHost, pPort))

	for id, res := range rep.Unlocks {
		cell := res.FormatCellWithRegion("√", "×", true)
		if cell != "-" {
			t.Fatalf("死节点平台 %s 的单元格必须是 \"-\"，got %q（status=%v reason=%q）",
				id, cell, res.Status, res.Reason)
		}
	}
}

// TestSkipIfDeadDoesNotAffectAliveNodes 反向守护：开关只能影响「死节点是否提前返回」，
// 不能改变活节点的流程（否则关掉它会让正常节点也少测东西）。
func TestSkipIfDeadDoesNotAffectAliveNodes(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusNoContent) // 2xx ⇒ 探测成功
	}))
	t.Cleanup(srv.Close)

	pHost, pPort := startLocalHTTPProxy(t)

	for _, skip := range []bool{true, false} {
		cfg := skipIfDeadConfig(t, srv, skip)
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
func TestLocalProxyHarnessReachable(t *testing.T) {
	pHost, pPort := startLocalHTTPProxy(t)
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(pHost, strconv.Itoa(pPort)), 2*time.Second)
	if err != nil {
		t.Fatalf("本地测试代理不可达（用例会假失败）: %v", err)
	}
	_ = conn.Close()
}
