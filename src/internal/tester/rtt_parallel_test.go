package tester

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/antryx/nodechecker/internal/config"
	"github.com/antryx/nodechecker/internal/proxyclient"
)

// TestP5RTTSamplesRunInParallel 守住「RTT 采样两路并发」这条优化：
// 探测服务端每个请求固定睡 60ms，26 次采样串行需要 1.56s，
// 两路并发应接近 0.8s（其中 2 个样本来自新建连接，会被按冷启动剔除）。若有人把采样改回串行，这里会立刻变慢并失败。
func TestP5RTTSamplesRunInParallel(t *testing.T) {
	const delay = 60 * time.Millisecond
	const count = 26
	var inFlight, maxInFlight atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := inFlight.Add(1)
		defer inFlight.Add(-1)
		for {
			cur := maxInFlight.Load()
			if n <= cur || maxInFlight.CompareAndSwap(cur, n) {
				break
			}
		}
		time.Sleep(delay)
		w.WriteHeader(http.StatusNoContent)
	}))
	defer target.Close()

	pHost, pPort := startLocalHTTPProxy(t)
	cli, err := proxyclient.New(map[string]any{"name": "rtt-parallel", "type": "http", "server": pHost, "port": pPort}, nil)
	if err != nil {
		t.Fatalf("proxyclient.New: %v", err)
	}
	defer cli.Close()

	cfg := config.DefaultConfig()
	cfg.Latency.PingCount = count
	cfg.Latency.TimeoutMS = 3000
	httpCli := cli.HTTPClient(config.LatencyTimeoutDuration(cfg.Latency.TimeoutMS), 0)

	rep := &NodeReport{}
	start := time.Now()
	NewRunner(cfg).sampleKeepAliveRTT(context.Background(), httpCli, target.URL+"/generate_204", rep)
	elapsed := time.Since(start)

	if rep.P95Samples < MinP95Samples {
		t.Fatalf("samples=%d, want >= %d", rep.P95Samples, MinP95Samples)
	}
	if got := maxInFlight.Load(); got < 2 {
		t.Fatalf("max in-flight probes=%d, want >=2（采样已退化为串行）", got)
	}
	if serial := count * delay; elapsed > serial*3/4 {
		t.Fatalf("elapsed=%v, want < %v（串行应为 %v）", elapsed, serial*3/4, serial)
	}
}
