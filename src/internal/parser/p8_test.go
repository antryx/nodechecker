package parser

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/antryx/nodechecker/internal/config"
)

func TestP8RedirectStripsRefererAndBlocksHTTPSDowngrade(t *testing.T) {
	var seenReferer atomic.Value
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenReferer.Store(r.Header.Get("Referer"))
		_, _ = w.Write([]byte("ss://YWVzLTEyOC1nY206cGFzcw@1.2.3.4:8388#ok\n"))
	}))
	defer target.Close()

	// HTTP -> HTTP redirect strips Referer (and still works).
	src := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Referer", "https://panel.example/sub?token=secret")
		http.Redirect(w, r, target.URL+"/final", http.StatusFound)
	}))
	defer src.Close()

	data, err := fetchWithPolicyStatus(src.URL+"/sub?token=secret", "test-ua", 5, "", false, true, nil)
	if err != nil {
		t.Fatalf("expected HTTP redirect to succeed, got %v", err)
	}
	if !strings.Contains(string(data), "ss://") {
		t.Fatalf("unexpected body: %q", string(data))
	}
	if got, _ := seenReferer.Load().(string); got != "" {
		t.Fatalf("expected Referer stripped on redirect, got %q", got)
	}

	// HTTPS -> HTTP downgrade must be rejected.
	downgrade := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/plain", http.StatusFound)
	}))
	defer downgrade.Close()

	_, err = fetchWithPolicyStatus(downgrade.URL+"/sub", "test-ua", 5, "", false, true, nil)
	if err == nil {
		t.Fatal("expected HTTPS->HTTP redirect to fail")
	}
	// Note: self-signed cert may fail before redirect check in fetchWithPolicyStatus;
	// verify the downgrade policy directly via the same client CheckRedirect contract.
	if !strings.Contains(err.Error(), "HTTPS") && !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("unexpected error: %v", err)
	}

	// Direct verification of HTTPS -> HTTP downgrade check in CheckRedirect:
	// use a custom TLS round-tripper or assert redirect handler rejects scheme drop.
	reqHTTPS, _ := http.NewRequest(http.MethodGet, "https://sub.example/a?token=1", nil)
	reqHTTPS.Header.Set("Referer", "https://sub.example/a?token=1")
	reqHTTP, _ := http.NewRequest(http.MethodGet, "http://cdn.example/b", nil)
	reqHTTP.Header.Set("Referer", "https://sub.example/a?token=1")
	if err := checkSubscriptionRedirect(reqHTTP, []*http.Request{reqHTTPS}); err == nil || !strings.Contains(err.Error(), "HTTPS") {
		t.Fatalf("expected HTTPS->HTTP downgrade rejection, got %v", err)
	}
	reqHTTPS2, _ := http.NewRequest(http.MethodGet, "https://cdn.example/b", nil)
	reqHTTPS2.Header.Set("Referer", "https://sub.example/a?token=1")
	if err := checkSubscriptionRedirect(reqHTTPS2, []*http.Request{reqHTTPS}); err != nil {
		t.Fatalf("expected HTTPS->HTTPS cross-origin redirect to stay allowed, got %v", err)
	}
	if reqHTTPS2.Header.Get("Referer") != "" {
		t.Fatalf("expected Referer stripped on cross-origin HTTPS redirect, got %q", reqHTTPS2.Header.Get("Referer"))
	}
}

func TestP8AllInvalidRowsRetryFallbackAndFailProbe(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := hits.Add(1)
		if n == 1 {
			_, _ = w.Write([]byte("vmess://THIS_IS_BROKEN_1#b1\n"))
			return
		}
		_, _ = w.Write([]byte("ss://YWVzLTEyOC1nY206cGFzcw@1.2.3.4:8388#good\n"))
	}))
	defer srv.Close()

	cfg := config.DefaultConfig().Inputs
	cfg.SubTimeoutSec = 5
	res := ProbeSubscription(srv.URL+"/sub", cfg)
	if res.Err != nil || res.ValidNodes != 1 || res.InvalidNodes != 0 {
		t.Fatalf("expected fallback UA to recover valid node, got %+v", res)
	}

	srvBad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("vmess://THIS_IS_BROKEN_1#b1\nvmess://THIS_IS_BROKEN_2#b2\n"))
	}))
	defer srvBad.Close()

	badRes := ProbeSubscription(srvBad.URL+"/sub", cfg)
	if badRes.Err == nil || badRes.ValidNodes != 0 || badRes.InvalidNodes != 2 {
		t.Fatalf("expected ProbeSubscription to fail when all rows invalid, got %+v", badRes)
	}
	if !strings.Contains(badRes.Err.Error(), "无效占位行") {
		t.Fatalf("expected placeholder-row failure message, got %v", badRes.Err)
	}
}

func TestP8PrevBodyDedupRunsBeforeProviderExpansion(t *testing.T) {
	var provCalls atomic.Int32
	body := `proxy-providers:
  p1:
    type: http
    url: https://provider.example/p1.yaml
`
	var subHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		subHits.Add(1)
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()

	cfg := config.DefaultConfig().Inputs
	cfg.SubTimeoutSec = 5
	cfg.ExpandProviders = true
	_, _ = loadFromRemoteURLStatus(srv.URL+"/sub", cfg, func(u string) ([]byte, error) {
		provCalls.Add(1)
		return []byte("proxies: []\n"), nil
	}, nil)
	if subHits.Load() < 2 {
		t.Fatalf("expected at least 2 UA fetches to verify dedup, got %d", subHits.Load())
	}
	if provCalls.Load() != 1 {
		t.Fatalf("expected identical body to skip re-expanding provider (1 call), got %d", provCalls.Load())
	}
}

func TestP8ProviderBudgetCapsRequestsAndBytes(t *testing.T) {
	var b strings.Builder
	b.WriteString("proxy-providers:\n")
	for i := range maxProviderRequests + 10 {
		fmt.Fprintf(&b, "  p%d:\n    type: http\n    url: https://provider.example/p%d.yaml\n", i, i)
	}
	var calls atomic.Int32
	_, _ = ParseContentOrderPreserving([]byte(b.String()), "sub", true, func(u string) ([]byte, error) {
		calls.Add(1)
		return []byte("proxies:\n  - name: ok\n    type: ss\n    server: 1.2.3.4\n    port: 8388\n    cipher: aes-128-gcm\n    password: p\n"), nil
	})
	if int(calls.Load()) != maxProviderRequests {
		t.Fatalf("expected provider fanout capped at %d, got %d", maxProviderRequests, calls.Load())
	}

	cfg := config.DefaultConfig().Inputs
	cfg.SubTimeoutSec = 5
	budget, cancel := newProviderBudget(cfg)
	defer cancel()
	budget.totalBytes.Store(maxProviderTotalBytes)
	if _, err := budget.fetcher(cfg)("https://provider.example/over.yaml"); err == nil {
		t.Fatal("expected provider byte budget to reject fetch once exhausted")
	}
}
