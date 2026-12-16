package proxyclient

import (
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

func TestP2HTTPClientMaxRedirectsZeroDisablesRedirects(t *testing.T) {
	var hitTarget atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/target" {
			hitTarget.Store(true)
			w.WriteHeader(http.StatusOK)
			return
		}
		http.Redirect(w, r, "/target", http.StatusFound)
	}))
	defer srv.Close()

	c := &Client{
		Transport: &http.Transport{
			DialContext: (&net.Dialer{Timeout: 2 * time.Second}).DialContext,
		},
	}

	resp, err := c.HTTPClient(5*time.Second, 0).Get(srv.URL + "/start")
	if err != nil {
		t.Fatalf("GET with maxRedirects=0 failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("expected 302 without following redirect, got %d", resp.StatusCode)
	}
	if hitTarget.Load() {
		t.Fatalf("maxRedirects=0 followed redirect to /target")
	}

	resp2, err := c.HTTPClient(5*time.Second, -1).Get(srv.URL + "/start")
	if err != nil {
		t.Fatalf("GET with maxRedirects=-1 failed: %v", err)
	}
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusOK || !hitTarget.Load() {
		t.Fatalf("expected default redirect following for maxRedirects<0, got status=%d hitTarget=%v", resp2.StatusCode, hitTarget.Load())
	}
}
