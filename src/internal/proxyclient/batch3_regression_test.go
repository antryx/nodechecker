package proxyclient

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/juju/ratelimit"
)

func TestB3HTTPClientMaxRedirectsExact(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var step int
		_, _ = fmt.Sscanf(r.URL.Path, "/%d", &step)
		if step < 4 {
			http.Redirect(w, r, fmt.Sprintf("/%d", step+1), http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	c := &Client{
		Transport: &http.Transport{
			DialContext: (&net.Dialer{Timeout: 2 * time.Second}).DialContext,
		},
	}

	for _, tc := range []struct {
		maxRedirects int
		wantPath     string
		wantCode     int
	}{
		{0, "/0", http.StatusFound},
		{1, "/1", http.StatusFound},
		{2, "/2", http.StatusFound},
		{3, "/3", http.StatusFound},
		{4, "/4", http.StatusOK},
	} {
		resp, err := c.HTTPClient(5*time.Second, tc.maxRedirects).Get(srv.URL + "/0")
		if tc.wantCode == http.StatusFound {
			if err != nil {
				t.Fatalf("maxRedirects=%d unexpected err: %v", tc.maxRedirects, err)
			}
		} else if err != nil {
			t.Fatalf("maxRedirects=%d expected 200, err: %v", tc.maxRedirects, err)
		}
		resp.Body.Close()
		if resp.StatusCode != tc.wantCode || resp.Request.URL.Path != tc.wantPath {
			t.Fatalf("maxRedirects=%d got code=%d path=%s, want %d %s",
				tc.maxRedirects, resp.StatusCode, resp.Request.URL.Path, tc.wantCode, tc.wantPath)
		}
	}
}

func TestB3TakeTokensWithContextLeavesNoNegativeDebt(t *testing.T) {
	bucket := ratelimit.NewBucketWithRate(100, 100)
	bucket.TakeAvailable(100)

	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(40*time.Millisecond, cancel)

	err := takeTokensWithContext(bucket, 1000, ctx, context.Background())
	if err != context.Canceled {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
	if avail := bucket.Available(); avail < 0 {
		t.Fatalf("cancelled token wait left negative bucket debt: %d", avail)
	}
}
