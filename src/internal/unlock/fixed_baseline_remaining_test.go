package unlock

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestFixedBaselineDisneyCloudFrontDenyVetoesPositiveSession(t *testing.T) {
	positive := disneyAPIProbe{
		attempted: true, code: "session_ok", httpCode: http.StatusOK,
		sup: "t", cc: "US", ccState: "ok", minted: "acc", errKind: "none", keySrc: "test", bucket: "none",
	}
	cloudFront := disneyAPIProbe{
		attempted: true, code: "cf_country", httpCode: http.StatusForbidden,
		sup: "-", ccState: "empty", minted: "-", errKind: "none", keySrc: "test", bucket: "none",
	}
	got := evaluateDisney(context.Background(), disneyProbeSet{
		web: emptyDisneyWeb("skip"), reg: positive, pub: cloudFront,
	})
	if got.Status != StatusLocked {
		t.Fatalf("CloudFront country denial must veto a positive session: %+v", got)
	}
}

func TestFixedBaselineMissingHostingIsNotExplicitFalse(t *testing.T) {
	newProfile := func() *IPProfile {
		return &IPProfile{
			IP: "203.0.113.21", LandingCountry: "US", WHOISCountry: "US",
			ASOrg: "U.S. Federal Agency", HasIPAPI: true, HasWHOIS: true,
		}
	}
	missing := newProfile()
	EvaluateCleanIPModel(missing)
	if missing.PrimaryType != TypeUnknown {
		t.Fatalf("missing hosting must not be treated as false: %+v", missing)
	}
	explicitFalse := newProfile()
	explicitFalse.HasRawHosting = true
	EvaluateCleanIPModel(explicitFalse)
	if explicitFalse.PrimaryType != TypeGovernment {
		t.Fatalf("explicit hosting=false should retain government evidence: %+v", explicitFalse)
	}
	explicitTrue := newProfile()
	explicitTrue.RawHosting = true
	explicitTrue.HasRawHosting = true
	EvaluateCleanIPModel(explicitTrue)
	if explicitTrue.PrimaryType != TypeHosting {
		t.Fatalf("explicit hosting=true should remain hosting: %+v", explicitTrue)
	}
}

func TestFixedBaselineChatGPTOptionalTraceCannotConsumeNodeBudget(t *testing.T) {
	routes := chatGPTOKRoutes()
	routes["api.openai.com/compliance/cookie_requirements"] = chatGPTRoute{code: http.StatusOK, body: `{"country":"US"}`}
	traceRelease := make(chan struct{})
	env, cleanup := newChatGPTRouteEnv(t, routes, nil, func(r *http.Request) {
		if strings.EqualFold(r.Host, "chatgpt.com") && r.URL.Path == "/cdn-cgi/trace" {
			select {
			case <-traceRelease:
			case <-r.Context().Done():
			}
		}
	})
	defer cleanup()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	start := time.Now()
	got := env.probeChatGPTRegion(ctx)
	close(traceRelease)
	if elapsed := time.Since(start); elapsed > 700*time.Millisecond {
		t.Fatalf("slow optional trace consumed the node budget: %v (%+v)", elapsed, got)
	}
	if got.region != "US" || got.err != nil {
		t.Fatalf("compliance verdict should survive a slow optional trace: %+v", got)
	}
}

func TestFixedBaselineDirectClientsConstrainOriginAndRedirects(t *testing.T) {
	for _, tc := range []struct {
		raw  string
		host string
		want bool
	}{
		{"https://stat.ripe.net/data/whois", "stat.ripe.net", true},
		{"https://STAT.RIPE.NET:443/data/whois", "stat.ripe.net", true},
		{"http://stat.ripe.net/data/whois", "stat.ripe.net", false},
		{"https://stat.ripe.net:8443/data/whois", "stat.ripe.net", false},
		{"https://evil.example/data/whois", "stat.ripe.net", false},
	} {
		u, err := url.Parse(tc.raw)
		if err != nil {
			t.Fatal(err)
		}
		if got := directOriginURL(u, tc.host); got != tc.want {
			t.Errorf("directOriginURL(%q)=%v, want %v", tc.raw, got, tc.want)
		}
	}
	for _, client := range []*http.Client{directWHOISClient, directTorListClient} {
		req := &http.Request{URL: &url.URL{Scheme: "https", Host: "evil.example"}}
		if err := client.CheckRedirect(req, []*http.Request{req}); err != http.ErrUseLastResponse {
			t.Fatalf("direct client followed a redirect: %v", err)
		}
	}
	transport := directWHOISClient.Transport.(*directOriginTransport)
	badReq := &http.Request{URL: &url.URL{Scheme: "http", Host: "stat.ripe.net"}}
	if _, err := transport.RoundTrip(badReq); err == nil {
		t.Fatal("direct transport accepted a non-HTTPS request")
	}
}

func TestFixedBaselineTorSharedTransportErrorDoesNotStartNegativeCache(t *testing.T) {
	resetTorExitListCache()
	t.Cleanup(resetTorExitListCache)

	var lines []string
	for i := 1; i <= 12; i++ {
		lines = append(lines, fmt.Sprintf("185.220.101.%d", i))
	}
	body := strings.Join(lines, "\n") + "\n"
	var hits atomic.Int32
	cli := &http.Client{Transport: funcRoundTripper(func(req *http.Request) (*http.Response, error) {
		if hits.Add(1) <= 2 {
			return nil, errors.New("shared transport failed")
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader(body)),
			Request:    req,
		}, nil
	})}

	if loaded, hit := queryTorExitListCached(context.Background(), context.Background(), cli, "185.220.101.5"); loaded || hit {
		t.Fatalf("failed shared fetch must not produce a Tor result: loaded=%v hit=%v", loaded, hit)
	}
	if loaded, hit := queryTorExitListCached(context.Background(), context.Background(), cli, "185.220.101.5"); !loaded || !hit {
		t.Fatalf("transport failure must be retryable instead of a negative-cache hit: loaded=%v hit=%v", loaded, hit)
	}
	if got := hits.Load(); got != 3 {
		t.Fatalf("got %d fetches, want two failed attempts followed by one retry", got)
	}
}
