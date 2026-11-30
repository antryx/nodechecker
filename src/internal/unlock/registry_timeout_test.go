package unlock

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// TestNewClientRespectsContextTimeout 回归测试：
// NewClient 不得设置 http.Client.Timeout，否则用户调大 unlock.timeout_sec 会被静默忽略。
//
// 场景：服务端 500ms 才响应，调用方 ctx 超时设为 2s。
//
//	· 正确行为：请求应在 ~500ms 成功完成
//	· 错误行为（客户端硬编码 100ms）：请求提前失败
func TestNewClientRespectsContextTimeout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(300 * time.Millisecond)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()

	env := &SharedEnv{BaseTransport: http.DefaultTransport.(*http.Transport)}

	// 模拟检测器传入一个较小的硬编码超时（真实代码里是 10s/12s）。
	// 关键：这个值不应成为请求的实际上限，语义应以 ctx 为准。
	cli := env.NewClient(100*time.Millisecond, 3)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	code, _, _, err := doRequestRead(ctx, cli, http.MethodGet, srv.URL, nil, nil, 4096)
	if err != nil {
		t.Fatalf("请求不应超时失败（ctx 给 2s，服务端 300ms 响应）: %v", err)
	}
	if code != http.StatusOK {
		t.Fatalf("期望 200，实际 %d", code)
	}
}

// TestNewClientContextCancellationStillWorks 确认去掉 Client.Timeout 后，
// ctx 取消仍然能及时中断请求（不引入「永不超时」的风险）。
func TestNewClientContextCancellationStillWorks(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(5 * time.Second)
	}))
	defer srv.Close()

	env := &SharedEnv{BaseTransport: http.DefaultTransport.(*http.Transport)}
	cli := env.NewClient(10*time.Second, 3)

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	start := time.Now()
	_, _, _, err := doRequestRead(ctx, cli, http.MethodGet, srv.URL, nil, nil, 4096)
	elapsed := time.Since(start)

	if err == nil {
		t.Fatal("ctx 超时后应返回错误")
	}
	if elapsed > 2*time.Second {
		t.Fatalf("ctx 取消应立即生效，实际耗时 %v", elapsed)
	}
}
