package unlock

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
)

func TestSharedEnvClientsRespectZeroMaxRedirects(t *testing.T) {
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

	env := &SharedEnv{BaseTransport: srv.Client().Transport.(*http.Transport)}

	for _, tc := range []struct {
		name   string
		client *http.Client
		want   int
		hit    bool
	}{
		{"NewClient(0)", env.NewClient(0), http.StatusFound, false},
		{"NewClient(-1)", env.NewClient(-1), http.StatusOK, true},
		{"NewBrowserClient(0)", env.NewBrowserClient(0), http.StatusFound, false},
		{"NewBrowserClient(-1)", env.NewBrowserClient(-1), http.StatusOK, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hitTarget.Store(false)
			resp, err := tc.client.Get(srv.URL + "/start")
			if err != nil {
				t.Fatalf("GET failed: %v", err)
			}
			resp.Body.Close()
			if resp.StatusCode != tc.want || hitTarget.Load() != tc.hit {
				t.Fatalf("got status=%d hit=%v, want status=%d hit=%v", resp.StatusCode, hitTarget.Load(), tc.want, tc.hit)
			}
		})
	}
}
