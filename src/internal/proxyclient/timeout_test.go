package proxyclient

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestTransportUsesRequestTimeout(t *testing.T) {
	c, err := New(map[string]any{"name": "test", "type": "http", "server": "127.0.0.1", "port": 9}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if c.Transport.ResponseHeaderTimeout != 0 || c.Transport.TLSHandshakeTimeout != 0 {
		t.Fatalf("transport overrides configured timeout: %+v", c.Transport)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(150 * time.Millisecond)
		_, _ = io.WriteString(w, "ok")
	}))
	defer srv.Close()
	c.Transport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL, nil)
	if resp, err := c.HTTPClient(0, 3).Do(req); err == nil {
		resp.Body.Close()
		t.Fatal("short request deadline ignored")
	} else if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("unexpected timeout error: %v", err)
	}
	req, _ = http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL, nil)
	resp, err := c.HTTPClient(time.Second, 3).Do(req)
	if err != nil {
		t.Fatalf("longer request timeout was overridden: %v", err)
	}
	resp.Body.Close()
}
