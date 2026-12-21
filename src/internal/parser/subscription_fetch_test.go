package parser

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/antryx/nodechecker/internal/config"
)

const fetchTestYAML = "proxies:\n" +
	"  - {name: GOOD1, type: ss, server: 1.2.3.4, port: 8388, cipher: aes-128-gcm, password: p}\n" +
	"  - {name: GOOD2, type: trojan, server: 1.2.3.5, port: 443, password: p}\n"

// TestProbeSubscriptionReportsStatusAndNodes 确认 -validate -online 用的探针确实会拉取并解析。
func TestProbeSubscriptionReportsStatusAndNodes(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(fetchTestYAML))
	}))
	defer srv.Close()

	cfg := config.DefaultConfig()
	cfg.Normalize()
	res := ProbeSubscription(srv.URL+"/sub", cfg.Inputs)
	if res.Err != nil {
		t.Fatalf("ProbeSubscription 失败: %v", res.Err)
	}
	if res.StatusCode != http.StatusOK {
		t.Fatalf("StatusCode = %d, want 200", res.StatusCode)
	}
	if res.Nodes != 2 {
		t.Fatalf("Nodes = %d, want 2", res.Nodes)
	}
	if res.Bytes <= 0 {
		t.Fatalf("Bytes = %d, want > 0", res.Bytes)
	}
}

func TestProviderFailurePreservesInlineNodesAndWarnings(t *testing.T) {
	const doc = `proxies:
  - {name: inline, type: ss, server: 192.0.2.10, port: 8388, cipher: aes-128-gcm, password: pw}
proxy-providers:
  broken:
    type: http
    url: http://127.0.0.1:1/provider.yaml
`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(doc)) }))
	defer srv.Close()
	cfg := config.DefaultConfig().Inputs
	cfg.SubTimeoutSec = 2
	cfg.Subscriptions = []string{srv.URL + "/sub"}
	groups, warnings := ParseSources(cfg)
	if len(groups) != 1 || groups[0].Err != "" || len(groups[0].Entries) != 1 || groups[0].Entries[0].Name != "inline" {
		t.Fatalf("normal parse lost inline node: groups=%+v warnings=%v", groups, warnings)
	}
	if len(groups[0].ProviderWarnings) != 1 || len(warnings) != 1 || !strings.Contains(warnings[0], "provider") || !strings.Contains(warnings[0], "拉取失败") {
		t.Fatalf("provider warning not propagated: groups=%+v warnings=%v", groups, warnings)
	}
	probe := ProbeSubscription(srv.URL+"/sub", cfg)
	if probe.Err != nil || probe.Nodes != 1 || probe.ValidNodes != 1 || len(probe.ProviderWarnings) != 1 || !strings.Contains(probe.ProviderWarnings[0], "拉取失败") {
		t.Fatalf("online probe lost partial failure: %+v", probe)
	}
}

func TestProviderFailurePreservesOtherProviders(t *testing.T) {
	const doc = `proxy-providers:
  z:
    url: https://provider.example/z.yaml
  bad:
    url: https://provider.example/bad.yaml
  a:
    url: https://provider.example/a.yaml
`
	entries, warnings, err := parseContentWithWarnings([]byte(doc), "mixed", true, func(u string) ([]byte, error) {
		if strings.Contains(u, "/bad.yaml") {
			return nil, errors.New("provider unavailable")
		}
		name := "a"
		if strings.Contains(u, "/z.yaml") {
			name = "z"
		}
		return []byte("trojan://pw@198.51.100.9:443#" + name), nil
	})
	if err != nil || strings.Join(namesOf(entries), ",") != "z,a" || len(warnings) != 1 || !strings.Contains(warnings[0], "拉取失败") {
		t.Fatalf("entries=%v warnings=%v err=%v", namesOf(entries), warnings, err)
	}
}

func TestProviderWarningsFollowSuccessfulSubscriptionBody(t *testing.T) {
	const failedProvider = `proxy-providers:
  broken:
    type: http
    url: https://provider.example/broken.yaml
`
	var subHits, providerHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if subHits.Add(1) == 1 {
			_, _ = w.Write([]byte(failedProvider))
			return
		}
		_, _ = w.Write([]byte(fetchTestYAML))
	}))
	defer srv.Close()
	cfg := config.DefaultConfig().Inputs
	cfg.SubTimeoutSec = 2
	var probe ProbeResult
	entries, err := loadFromRemoteURLStatus(srv.URL+"/sub", cfg, func(string) ([]byte, error) {
		providerHits.Add(1)
		return nil, errors.New("provider unavailable")
	}, &probe)
	if err != nil || len(entries) != 2 || len(probe.ProviderWarnings) != 0 || subHits.Load() != 2 || providerHits.Load() != 1 {
		t.Fatalf("entries=%d warnings=%v sub=%d provider=%d err=%v", len(entries), probe.ProviderWarnings, subHits.Load(), providerHits.Load(), err)
	}
}

// TestProbeSubscriptionReportsUnparseableBody 确认「能拉但解析不出节点」会被当作失败上报，
// 而不是安静地返回 0 个节点（这正是 -validate 之前给人的错误信心）。
func TestProbeSubscriptionReportsUnparseableBody(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("this is not a subscription\n"))
	}))
	defer srv.Close()

	cfg := config.DefaultConfig()
	cfg.Normalize()
	res := ProbeSubscription(srv.URL+"/sub", cfg.Inputs)
	if res.Err == nil {
		t.Fatalf("期望报告失败，实际 Nodes=%d Err=nil", res.Nodes)
	}
	if res.StatusCode != http.StatusOK {
		t.Fatalf("StatusCode = %d, want 200（能拉到，但解析不出节点）", res.StatusCode)
	}
}

// TestSubscriptionUAChurnOnUnparseableBody 记录失败路径的下载次数：
// 重复响应只跳过重复解析，仍会尝试所有不同 UA，最后再试一次 ?flag=meta。
func TestSubscriptionUAChurnOnUnparseableBody(t *testing.T) {
	var hits atomic.Int32
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		paths = append(paths, r.URL.RequestURI())
		_, _ = w.Write([]byte(strings.Repeat("not a node line\n", 100)))
	}))
	defer srv.Close()

	cfg := config.DefaultConfig()
	cfg.Normalize()
	cfg.Inputs.Subscriptions = []string{srv.URL + "/sub"}
	if _, errs := ParseSources(cfg.Inputs); len(errs) == 0 {
		t.Fatalf("期望产生解析失败警告")
	}
	if got := hits.Load(); got != 4 {
		t.Fatalf("请求次数 = %d, want 4（3 个不同 UA + 1 次 flag=meta）; paths=%v", got, paths)
	}
	last := paths[len(paths)-1]
	if !strings.Contains(last, "flag=meta") {
		t.Fatalf("最后一次请求 = %q, want 带 flag=meta", last)
	}
}

// TestSubscriptionFetchRefusesLinkLocal 确认订阅链接无法被用来访问内网/云元数据地址。
func TestSubscriptionFetchRefusesLinkLocal(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Normalize()
	cfg.Inputs.SubTimeoutSec = 3
	cfg.Inputs.Subscriptions = []string{"http://169.254.169.254/latest/meta-data/"}

	_, errs := ParseSources(cfg.Inputs)
	if len(errs) == 0 {
		t.Fatalf("期望内网地址被拒绝")
	}
	joined := strings.Join(errs, " | ")
	if !strings.Contains(joined, "内网") && !strings.Contains(joined, "保留地址") {
		t.Fatalf("错误信息未说明内网拒绝: %s", joined)
	}
}

// TestSubscriptionFetchAllowsLoopback 确认本机回环仍然可用（本地面板是真实用法）。
func TestSubscriptionFetchAllowsLoopback(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(fetchTestYAML))
	}))
	defer srv.Close()

	cfg := config.DefaultConfig()
	cfg.Normalize()
	cfg.Inputs.Subscriptions = []string{srv.URL + "/sub"}
	groups, errs := ParseSources(cfg.Inputs)
	if len(errs) != 0 {
		t.Fatalf("回环订阅不应被拒: %v", errs)
	}
	if len(groups) != 1 || len(groups[0].Entries) != 2 {
		t.Fatalf("解析结果 = %+v, want 1 个来源 2 个节点", groups)
	}
}

func TestSubscriptionUAChurnContinuesToValidChromeResponse(t *testing.T) {
	var hits atomic.Int32
	var sawChrome atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if strings.Contains(r.UserAgent(), "Chrome/") {
			sawChrome.Store(true)
			_, _ = w.Write([]byte(fetchTestYAML))
			return
		}
		_, _ = w.Write([]byte("<html><body>placeholder</body></html>"))
	}))
	defer srv.Close()

	cfg := config.DefaultConfig()
	cfg.Normalize()
	cfg.Inputs.Subscriptions = []string{srv.URL + "/sub"}
	groups, warnings := ParseSources(cfg.Inputs)
	if len(warnings) != 0 || len(groups) != 1 || len(groups[0].Entries) != 2 {
		t.Fatalf("valid Chrome fallback was skipped: groups=%+v warnings=%v hits=%d", groups, warnings, hits.Load())
	}
	if !sawChrome.Load() || hits.Load() < 3 {
		t.Fatalf("Chrome candidate was not reached: chrome=%v hits=%d", sawChrome.Load(), hits.Load())
	}
}

func TestProbeSubscriptionUsesRuntimeFallbacks(t *testing.T) {
	t.Run("bare loopback", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(fetchTestYAML)) }))
		defer srv.Close()
		res := ProbeSubscription(strings.TrimPrefix(srv.URL, "http://")+"/sub", config.DefaultConfig().Inputs)
		if res.Err != nil || res.Nodes != 2 || res.StatusCode != http.StatusOK {
			t.Fatalf("bare loopback: %+v", res)
		}
	})
	t.Run("user agent fallback", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.UserAgent() == "v2rayN/7.16.2" {
				_, _ = w.Write([]byte(fetchTestYAML))
				return
			}
			w.WriteHeader(http.StatusForbidden)
		}))
		defer srv.Close()
		cfg := config.DefaultConfig().Inputs
		res := ProbeSubscription(srv.URL, cfg)
		groups, warnings := ParseSources(config.InputsConfig{Subscriptions: []string{srv.URL}, SubTimeoutSec: cfg.SubTimeoutSec, SubUserAgent: cfg.SubUserAgent})
		if res.Err != nil || res.Nodes != 2 || res.StatusCode != http.StatusOK || len(warnings) != 0 || len(groups) != 1 || len(groups[0].Entries) != 2 {
			t.Fatalf("fallback differs: probe=%+v groups=%+v warnings=%v", res, groups, warnings)
		}
	})
	t.Run("flag meta fallback", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Query().Get("flag") == "meta" {
				_, _ = w.Write([]byte(fetchTestYAML))
				return
			}
			_, _ = w.Write([]byte("empty subscription"))
		}))
		defer srv.Close()
		res := ProbeSubscription(srv.URL+"/sub", config.DefaultConfig().Inputs)
		if res.Err != nil || res.Nodes != 2 || res.StatusCode != http.StatusOK || res.Bytes != len(fetchTestYAML) {
			t.Fatalf("flag meta fallback: %+v", res)
		}
	})
}
