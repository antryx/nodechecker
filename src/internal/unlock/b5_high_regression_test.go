package unlock

import (
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
)

// b5RoundTripFunc keeps the Disney+ auxiliary-path regressions independent of
// a public network while exercising the real request/classification code.
type b5RoundTripFunc func(*http.Request) (*http.Response, error)

func (f b5RoundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func b5TestResponse(req *http.Request, status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Header:     make(http.Header),
		Body:       io.NopCloser(strings.NewReader(body)),
		Request:    req,
	}
}

func TestB5IPProfileTimeoutIsNotCachedAndIsRetried(t *testing.T) {
	const ip = "198.51.100.253"
	const country = "US"
	key := ipProfileCacheKey(ip, country)
	ipProfileCache.Delete(key)
	t.Cleanup(func() { ipProfileCache.Delete(key) })

	var scamDials atomic.Int32
	tr := newRoutedTLSTransport(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Host {
		case "my.ippure.com":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"ip":"`+ip+`","countryCode":"US","fraudScore":5,"isResidential":false,"isBroadcast":true}`)
		case "scamalytics.com":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = io.WriteString(w, "Fraud Score: 12")
		default:
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	baseDial := tr.DialContext
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if strings.HasPrefix(addr, "scamalytics.com:") && scamDials.Add(1) == 1 {
			return nil, context.DeadlineExceeded
		}
		return baseDial(ctx, network, addr)
	}
	newEnv := func() *SharedEnv {
		return &SharedEnv{BaseTransport: tr, LandingIP: ip, LandingCountry: country, IPApiURL: "off", IPHTTPSURL: "off"}
	}

	first := newEnv().getOrFetchIPProfile(context.Background())
	if first == nil {
		t.Fatal("first profile call returned nil")
	}
	if _, cached := ipProfileCache.Load(key); cached {
		t.Fatal("timeout profile remained in the process-wide cache")
	}
	_ = newEnv().getOrFetchIPProfile(context.Background())
	if got := scamDials.Load(); got < 2 {
		t.Fatalf("timeout profile was reused instead of retried; scamalytics dials=%d", got)
	}
}
