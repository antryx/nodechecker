package parser

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/antryx/nodechecker/internal/config"
)

func TestP6LoadAllConcurrentPreservesOrderAndSkips404Retry(t *testing.T) {
	makeSub := func(name string, delay time.Duration) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			time.Sleep(delay)
			_, _ = fmt.Fprintf(w, "proxies:\n  - name: %s\n    type: ss\n    server: 1.2.3.4\n    port: 443\n    cipher: aes-128-gcm\n    password: pass\n", name)
		}))
	}
	s0 := makeSub("N0", 180*time.Millisecond)
	defer s0.Close()
	s1 := makeSub("N1", 120*time.Millisecond)
	defer s1.Close()
	s2 := makeSub("N2", 60*time.Millisecond)
	defer s2.Close()

	var notFoundHits atomic.Int32
	s3 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		notFoundHits.Add(1)
		w.WriteHeader(http.StatusNotFound)
	}))
	defer s3.Close()

	cfg := config.DefaultConfig().Inputs
	cfg.Subscriptions = []string{s0.URL, s1.URL, s2.URL, s3.URL}
	cfg.SubTimeoutSec = 5
	cfg.ExpandProviders = false

	start := time.Now()
	groups, warnings := ParseSources(cfg)
	elapsed := time.Since(start)

	if len(groups) != 4 {
		t.Fatalf("got %d groups, want 4", len(groups))
	}
	for i, want := range []string{"N0", "N1", "N2"} {
		if len(groups[i].Entries) != 1 || groups[i].Entries[0].Name != want {
			t.Fatalf("group[%d] = %+v, want single entry %q", i, groups[i].Entries, want)
		}
	}
	if groups[3].Err == "" || len(warnings) != 1 {
		t.Fatalf("expected 1 warning for 404 group, got err=%q warnings=%v", groups[3].Err, warnings)
	}
	if got := notFoundHits.Load(); got != 1 {
		t.Fatalf("404 subscription hit %d times, want 1 (no UA or flag=meta retry)", got)
	}
	if elapsed >= 320*time.Millisecond {
		t.Fatalf("subscriptions fetched serially? elapsed=%v (serial sum ~360ms)", elapsed)
	}
}

func TestP6ProvidersConcurrentPreservesOrder(t *testing.T) {
	mainYAML := []byte(`
proxy-providers:
  p0:
    type: http
    url: https://p0.example.invalid/sub
  p1:
    type: http
    url: https://p1.example.invalid/sub
  p2:
    type: http
    url: https://p2.example.invalid/sub
`)
	fetcher := func(u string) ([]byte, error) {
		switch u {
		case "https://p0.example.invalid/sub":
			time.Sleep(120 * time.Millisecond)
			return []byte("proxies:\n  - {name: P0, type: ss, server: 1.1.1.1, port: 443, cipher: aes-128-gcm, password: p}\n"), nil
		case "https://p1.example.invalid/sub":
			time.Sleep(60 * time.Millisecond)
			return []byte("proxies:\n  - {name: P1, type: ss, server: 1.1.1.2, port: 443, cipher: aes-128-gcm, password: p}\n"), nil
		default:
			time.Sleep(10 * time.Millisecond)
			return []byte("proxies:\n  - {name: P2, type: ss, server: 1.1.1.3, port: 443, cipher: aes-128-gcm, password: p}\n"), nil
		}
	}
	start := time.Now()
	entries, err := ParseContentOrderPreserving(mainYAML, "main.yaml", true, fetcher)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("ParseContentOrderPreserving: %v", err)
	}
	if len(entries) != 3 || entries[0].Name != "P0" || entries[1].Name != "P1" || entries[2].Name != "P2" {
		t.Fatalf("unexpected provider entry order: %+v", entries)
	}
	if elapsed >= 170*time.Millisecond {
		t.Fatalf("providers fetched serially? elapsed=%v (serial sum ~190ms)", elapsed)
	}
}

func TestP6NonRetryableSubError(t *testing.T) {
	for _, msg := range []string{"HTTP 状态码 404", "HTTP 状态码 410", "仅支持 HTTP(S) 订阅地址"} {
		if !isNonRetryableSubError(errors.New(msg)) {
			t.Errorf("isNonRetryableSubError(%q) = false, want true", msg)
		}
	}
	for _, msg := range []string{"HTTP 状态码 403", "HTTP 状态码 401", "HTTP 状态码 429", "HTTP 状态码 500", "context deadline exceeded"} {
		if isNonRetryableSubError(errors.New(msg)) {
			t.Errorf("isNonRetryableSubError(%q) = true, want false", msg)
		}
	}
}
