package unlock

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestGeminiDoesNotFollowHTTPDowngrade(t *testing.T) {
	var insecureHits atomic.Int32
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		insecureHits.Add(1)
		_, _ = w.Write([]byte(`<title>Gemini</title>[1,null,null,1,2,"USA"]`))
	}))
	defer plain.Close()
	secure := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://gemini.google.com/app", http.StatusFound)
	}))
	defer secure.Close()
	tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		target := secure.Listener.Addr().String()
		if strings.HasSuffix(addr, ":80") {
			target = plain.Listener.Addr().String()
		}
		return (&net.Dialer{}).DialContext(ctx, network, target)
	}}
	defer tr.CloseIdleConnections()
	out := probeGeminiPage(context.Background(), &SharedEnv{BaseTransport: tr}, "https://gemini.google.com/app")
	if insecureHits.Load() != 0 || out.result.Reason != "foreign_redirect" {
		t.Fatalf("downgrade followed or not classified as unsafe: hits=%d outcome=%+v", insecureHits.Load(), out.result)
	}
}
