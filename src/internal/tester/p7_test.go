package tester

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/antryx/nodechecker/internal/config"
	"github.com/antryx/nodechecker/internal/parser"
)

func TestP7IsNonRetryableDeadError(t *testing.T) {
	yes := []NodeReport{
		{FailureKind: "parse", ErrorMsg: "invalid url"},
		{FailureKind: "budget", ErrorMsg: "单节点总预算耗尽"},
		{FailureKind: "network", ErrorMsg: "认证失败（密码 / UUID 错误）"},
	}
	for _, rep := range yes {
		if !isNonRetryableDeadError(rep) {
			t.Errorf("isNonRetryableDeadError(%+v) = false, want true", rep)
		}
	}
	no := []NodeReport{
		{FailureKind: "network", ErrorMsg: "连接超时（可能端口被墙 / 节点不可达）"},
		{FailureKind: "network", ErrorMsg: "连接被重置（可能被中间设备阻断）"},
		{FailureKind: "network", ErrorMsg: "连接被拒绝（服务端未监听该端口）"},
		{FailureKind: "network", ErrorMsg: "连接被对端提前关闭（协议或密码不匹配）"},
		{FailureKind: "network", ErrorMsg: "TLS/握手失败（证书或 SNI 不匹配）"},
		{FailureKind: "network", ErrorMsg: ""},
	}
	for _, rep := range no {
		if isNonRetryableDeadError(rep) {
			t.Errorf("isNonRetryableDeadError(%+v) = true, want false", rep)
		}
	}
}

func TestP7AuthFailureSkipsRetryDeadWhileTimeoutRetries(t *testing.T) {
	// 1. 代理认证失败（HTTP 407）：Mihomo 报 auth 错误，应只尝试 1 次不触发 retry_dead。
	var authHits atomic.Int32
	authProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authHits.Add(1)
		w.Header().Set("Proxy-Authenticate", `Basic realm="test"`)
		w.WriteHeader(http.StatusProxyAuthRequired)
	}))
	defer authProxy.Close()
	aHost, aPortStr, _ := net.SplitHostPort(authProxy.Listener.Addr().String())
	aPort, _ := strconv.Atoi(aPortStr)

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	defer target.Close()

	cfg := config.DefaultConfig()
	cfg.Latency.ProbeURL = target.URL + "/ok"
	cfg.Latency.FallbackProbeURL = target.URL + "/ok2"
	cfg.Latency.TimeoutMS = 500
	cfg.Latency.PingCount = 3
	cfg.SpeedTest.Enabled = false
	cfg.Unlock.Enabled = false
	cfg.Advanced.Retry.Enabled = true
	cfg.Advanced.Retry.RetryDead = true
	cfg.Advanced.Retry.MaxAttempts = 2

	runner := NewRunner(cfg)
	authEntry := parser.NodeEntry{
		Index:  1,
		Name:   "错误密码HTTP节点",
		Type:   "http",
		Server: aHost + ":" + aPortStr,
		RawConfig: map[string]any{
			"name":     "错误密码HTTP节点",
			"type":     "http",
			"server":   aHost,
			"port":     aPort,
			"username": "u",
			"password": "wrong",
		},
	}
	repAuth := runner.testSingleNodeSafely(context.Background(), authEntry)
	if repAuth.Alive {
		t.Fatalf("expected auth failure to be dead, got %+v", repAuth)
	}
	if repAuth.ErrorMsg != "认证失败（密码 / UUID 错误）" {
		t.Fatalf("expected HTTP 407 classified as auth failure, got %q", repAuth.ErrorMsg)
	}
	if repAuth.Attempts != 1 || repAuth.Retried || authHits.Load() != 1 {
		t.Fatalf("HTTP 407 must skip fallback and retry_dead: attempts=%d retried=%v hits=%d err=%q",
			repAuth.Attempts, repAuth.Retried, authHits.Load(), repAuth.ErrorMsg)
	}

	// 2. 普通超时/502 失败仍必须保留 retry_dead（attempts=2）。
	var timeoutHits atomic.Int32
	slowProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		timeoutHits.Add(1)
		time.Sleep(800 * time.Millisecond)
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer slowProxy.Close()
	tHost, tPortStr, _ := net.SplitHostPort(slowProxy.Listener.Addr().String())
	tPort, _ := strconv.Atoi(tPortStr)

	slowEntry := parser.NodeEntry{
		Index:  2,
		Name:   "超时HTTP节点",
		Type:   "http",
		Server: tHost + ":" + tPortStr,
		RawConfig: map[string]any{
			"name":   "超时HTTP节点",
			"type":   "http",
			"server": tHost,
			"port":   tPort,
		},
	}
	repTimeout := runner.testSingleNodeSafely(context.Background(), slowEntry)
	if repTimeout.Alive || repTimeout.Attempts != 2 || !repTimeout.Retried {
		t.Fatalf("transient timeout must still trigger retry_dead: alive=%v attempts=%d retried=%v err=%q",
			repTimeout.Alive, repTimeout.Attempts, repTimeout.Retried, repTimeout.ErrorMsg)
	}
}

func TestClassifyRequestErrorAuthVariants(t *testing.T) {
	for _, raw := range []string{
		"HTTP need auth",
		"proxy need auth",
		"407 Proxy Authentication Required",
		"unauthorized",
		"invalid password",
	} {
		_, got := classifyRequestError(errors.New(raw))
		if got != "认证失败（密码 / UUID 错误）" {
			t.Errorf("classifyRequestError(%q) = %q, want 认证失败（密码 / UUID 错误）", raw, got)
		}
	}
	if _, got := classifyRequestError(errors.New("i/o timeout")); got != "连接超时（可能端口被墙 / 节点不可达）" {
		t.Errorf("unexpected timeout classification: %q", got)
	}
}
