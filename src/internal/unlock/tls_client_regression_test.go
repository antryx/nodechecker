package unlock

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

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
