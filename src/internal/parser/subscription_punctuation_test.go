package parser

import (
	"io"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/antryx/nodechecker/internal/config"
)

func TestExplicitSubscriptionRetainsTrailingQueryComma(t *testing.T) {
	var mu sync.Mutex
	var queries []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		queries = append(queries, r.URL.RawQuery)
		mu.Unlock()
		_, _ = io.WriteString(w, "vless://00000000-0000-0000-0000-000000000001@example.com:443#node\n")
	}))
	defer srv.Close()
	cfg := config.DefaultConfig().Inputs
	raw := srv.URL + "/sub?token=value,"
	groups, _ := ParseSources(config.InputsConfig{Subscriptions: []string{raw}, SubTimeoutSec: 2})
	probe := ProbeSubscription(raw, cfg)
	if len(groups) != 1 || groups[0].Source != raw || probe.URL != raw {
		t.Fatalf("explicit URL changed: groups=%+v probe=%+v", groups, probe)
	}
	mu.Lock()
	defer mu.Unlock()
	for _, query := range queries {
		if query != "token=value," {
			t.Fatalf("server received altered query: %q", query)
		}
	}
	if len(queries) < 2 {
		t.Fatalf("expected runtime and online validation requests, got %v", queries)
	}
}

func TestExplicitProviderRetainsTrailingQueryComma(t *testing.T) {
	raw := "https://example.com/sub?token=value,"
	root := map[string]any{"proxy-providers": map[string]any{"p": map[string]any{"url": raw}}}
	urls := ExtractClashProviderURLs(root)
	if len(urls) != 1 || urls[0] != raw {
		t.Fatalf("provider URL changed: %#v", urls)
	}
}
