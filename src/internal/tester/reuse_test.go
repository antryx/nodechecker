package tester

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"

	"github.com/antryx/nodechecker/internal/config"
	"github.com/antryx/nodechecker/internal/parser"
)

// TestRunAllReusesIdenticalEndpointsOneToOne 效率优化验收：
// 同一入口换名字重复出现时只真正拨号一次，但输出仍与输入严格 1:1（行数、顺序、名字都不变）。
func TestRunAllReusesIdenticalEndpointsOneToOne(t *testing.T) {
	// 用仓库现成的本地 HTTP 代理 helper（探测走 CONNECT 隧道），保证可稳定拨通
	pHost, pPort := startLocalHTTPProxy(t)
	proxyAddr := pHost + ":" + strconv.Itoa(pPort)

	var conns atomic.Int32
	target := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	target.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			conns.Add(1)
		}
	}
	target.Start()
	t.Cleanup(target.Close)

	cfg := config.DefaultConfig()
	cfg.Network.Concurrent = 4
	cfg.Network.NodeTimeoutSec = 30
	cfg.Latency.ProbeURL = target.URL + "/generate_204"
	cfg.Latency.FallbackProbeURL = target.URL + "/generate_204"
	cfg.Latency.PingCount = 2
	cfg.Latency.TimeoutMS = 1500
	cfg.SpeedTest.Enabled = false
	cfg.Unlock.Enabled = false
	cfg.Advanced.Retry.Enabled = false

	entries := []parser.NodeEntry{
		{
			Index: 1, Name: "同名入口-A", Type: "http", Server: proxyAddr,
			RawConfig: map[string]any{"name": "同名入口-A", "type": "http", "server": pHost, "port": pPort},
		},
		{
			// 配置完全相同、只有名字不同 → 复用上一次检测结果
			Index: 2, Name: "同名入口-B", Type: "http", Server: proxyAddr,
			RawConfig: map[string]any{"name": "同名入口-B", "type": "http", "server": pHost, "port": pPort},
		},
		{
			Index: 3, Name: "不同端口", Type: "http", Server: "127.0.0.1:9",
			RawConfig: map[string]any{"name": "不同端口", "type": "http", "server": "127.0.0.1", "port": 9},
		},
	}

	reports := NewRunner(cfg).RunAll(context.Background(), entries, nil)

	if len(reports) != 3 {
		t.Fatalf("strict 1:1 broken: got %d reports for 3 entries", len(reports))
	}
	for i, wantName := range []string{"同名入口-A", "同名入口-B", "不同端口"} {
		if reports[i].Name != wantName || reports[i].Index != i+1 {
			t.Errorf("report[%d] identity = %q/%d, want %q/%d", i, reports[i].Name, reports[i].Index, wantName, i+1)
		}
	}
	if !reports[0].Alive || !reports[1].Alive {
		t.Fatalf("reused rows should both be alive: %+v / %+v", reports[0], reports[1])
	}
	// 复用生效时同配置两行只拨一轮；逐行重测则连接数近乎翻倍
	t.Logf("探测目标实际连接数 = %d", conns.Load())
	if got := conns.Load(); got > 12 {
		t.Errorf("连接数 %d 偏高，端点复用可能未生效", got)
	}
	if reports[2].Alive {
		t.Error("端口 9 的节点不应被判为可用")
	}
}

// TestGroupIdenticalEntriesKeepsEveryRow 单元级校验分组不变量：拼接后等于 0..n-1。
func TestGroupIdenticalEntriesKeepsEveryRow(t *testing.T) {
	entries := []parser.NodeEntry{
		{Index: 1, Name: "a", Type: "http", RawConfig: map[string]any{"type": "http", "server": "1.1.1.1", "port": 1}},
		{Index: 2, Name: "b", Type: "http", RawConfig: map[string]any{"type": "http", "server": "1.1.1.1", "port": 1}},
		{Index: 3, Name: "c", Type: "http", RawConfig: map[string]any{"type": "http", "server": "2.2.2.2", "port": 2}},
		{Index: 4, Name: "broken", Type: "vmess", ParseError: "bad"},
		{Index: 5, Name: "broken2", Type: "vmess", ParseError: "bad"}, // 坏行即使原因相同也必须各自一行
	}
	groups := groupIdenticalEntries(entries)
	seen := make([]int, 0, len(entries))
	for _, g := range groups {
		seen = append(seen, g...)
	}
	if len(seen) != len(entries) {
		t.Fatalf("lost rows: %d indices for %d entries", len(seen), len(entries))
	}
	for i, idx := range seen {
		if i != idx {
			t.Fatalf("order broken at %d: %v", i, seen)
		}
	}
	// 前两行同配置应同组，坏行必须单组
	if len(groups[0]) != 2 {
		t.Errorf("identical rows not grouped: %v", groups)
	}
	for _, g := range groups {
		if len(g) == 2 && (entries[g[0]].ParseError != "" || entries[g[1]].ParseError != "") {
			t.Errorf("parse-error rows must not be merged: %v", g)
		}
	}
}
