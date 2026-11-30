package unlock

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDisneyUncertainHTTP(t *testing.T) {
	for _, code := range []int{429, 500, 503, 403} {
		tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(code)
			_, _ = io.WriteString(w, "temporary failure")
		}))
		addr := strings.TrimPrefix(tlsSrv.URL, "https://")
		tr := tlsSrv.Client().Transport.(*http.Transport).Clone()
		tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		}
		got := detectDisney(context.Background(), &SharedEnv{BaseTransport: tr})
		tr.CloseIdleConnections()
		tlsSrv.Close()
		if got.Status != StatusError {
			t.Errorf("HTTP %d: %+v", code, got)
		}
	}
}
