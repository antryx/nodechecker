package unlock

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestBrowserRoundTripperPublishesFlightOnDialPanic(t *testing.T) {
	rt := newBrowserRoundTripper(&http.Transport{})
	var flight *h2Flight
	rt.dialFn = func(_ context.Context, addr, _ string) (net.Conn, string, error) {
		value, ok := rt.h2Flights.Load(addr)
		if !ok {
			panic("flight was not published")
		}
		flight = value.(*h2Flight)
		panic("dial panic")
	}
	req := httptest.NewRequest(http.MethodGet, "https://example.test/", nil)
	func() {
		defer func() {
			if recover() == nil {
				t.Error("dial panic was not propagated")
			}
		}()
		_, _ = rt.RoundTrip(req)
	}()
	if flight == nil {
		t.Fatal("dial did not run")
	}
	select {
	case <-flight.done:
	default:
		t.Fatal("panic left the HTTP/2 flight unpublished")
	}
	if _, ok := rt.h2Flights.Load("example.test:443"); ok {
		t.Fatal("panic left a stale HTTP/2 flight")
	}
}

func TestSharedClientsAllowConfiguredRedirectCount(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/start":
			http.Redirect(w, r, "/final", http.StatusFound)
		case "/final":
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	for _, tc := range []struct {
		name       string
		newClient  func(*SharedEnv, int) *http.Client
		wantStatus int
	}{
		{name: "standard zero", newClient: (*SharedEnv).NewClient, wantStatus: http.StatusFound},
		{name: "standard one", newClient: (*SharedEnv).NewClient, wantStatus: http.StatusNoContent},
		{name: "browser zero", newClient: (*SharedEnv).NewBrowserClient, wantStatus: http.StatusFound},
		{name: "browser one", newClient: (*SharedEnv).NewBrowserClient, wantStatus: http.StatusNoContent},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env := &SharedEnv{BaseTransport: &http.Transport{}}
			maxRedirects := 0
			if tc.wantStatus == http.StatusNoContent {
				maxRedirects = 1
			}
			client := tc.newClient(env, maxRedirects)
			resp, err := client.Get(srv.URL + "/start")
			if err != nil {
				t.Fatalf("Get: %v", err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != tc.wantStatus {
				t.Fatalf("status=%d, want %d", resp.StatusCode, tc.wantStatus)
			}
		})
	}
}
