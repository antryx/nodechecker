package unlock

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type batch3RoundTripFunc func(*http.Request) (*http.Response, error)

func (f batch3RoundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func batch3Resp(code int, body string, headers map[string]string) *http.Response {
	h := make(http.Header)
	for k, v := range headers {
		h.Set(k, v)
	}
	return &http.Response{
		StatusCode: code,
		Header:     h,
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

func TestBatch3PublicDNSIPv6Normalization(t *testing.T) {
	hits := []string{
		"1.1.1.1",
		"::ffff:1.1.1.1",
		"2606:4700:4700::1111",
		"2001:4860:4860:0000:0000:0000:0000:8888",
		"2620:00FE::0009",
		"2400:3200:BABA::0001",
	}
	for _, ip := range hits {
		if !isPublicDNSIP(ip) {
			t.Errorf("expected isPublicDNSIP(%q) = true", ip)
		}
	}
	if isPublicDNSIP("2001:db8::1") {
		t.Error("expected documentation IPv6 not to be classified as public DNS")
	}

	prof := &IPProfile{IP: "2001:4860:4860:0000:0000:0000:0000:8888"}
	EvaluateCleanIPModel(prof)
	if prof.Attribution != AttrNA || prof.PrimaryType != TypePublicDNS {
		t.Fatalf("unexpected IPv6 public DNS classification: attr=%q type=%q", prof.Attribution, prof.PrimaryType)
	}
}

func TestBatch3ParseRetryAfterSec(t *testing.T) {
	if got := parseRetryAfterSec(nil); got != 0 {
		t.Fatalf("nil header = %d, want 0", got)
	}
	h := http.Header{}
	h.Set("Retry-After", "45")
	if got := parseRetryAfterSec(h); got != 45 {
		t.Fatalf("integer Retry-After = %d, want 45", got)
	}
	h.Set("Retry-After", time.Now().Add(20*time.Second).UTC().Format(http.TimeFormat))
	if got := parseRetryAfterSec(h); got < 15 || got > 25 {
		t.Fatalf("date Retry-After = %d, want ~20", got)
	}
	h.Set("Retry-After", "invalid")
	if got := parseRetryAfterSec(h); got != 0 {
		t.Fatalf("invalid Retry-After = %d, want 0", got)
	}
}

func TestBatch3PerExit429Cooldowns(t *testing.T) {
	const ipLimited = "198.51.100.201"
	const ipHealthy = "198.51.100.202"
	defer func() {
		for _, ip := range []string{ipLimited, ipHealthy} {
			scamalyticsCooldowns.Delete(ip)
			stopforumspamCooldowns.Delete(ip)
			ipinfoCooldowns.Delete(ip)
		}
		scamalyticsCooldownsCount.Store(0)
		stopforumspamCooldownsCount.Store(0)
		ipinfoCooldownsCount.Store(0)
	}()

	var scamHits atomic.Int32
	scamCli := &http.Client{Transport: batch3RoundTripFunc(func(req *http.Request) (*http.Response, error) {
		scamHits.Add(1)
		if strings.Contains(req.URL.Path, ipLimited) {
			return batch3Resp(http.StatusTooManyRequests, "limit", map[string]string{"Retry-After": "60"}), nil
		}
		return batch3Resp(http.StatusOK, `{"score":"12"}`, nil), nil
	})}
	if sc, err := queryScamalyticsScoreErr(context.Background(), scamCli, ipLimited); err != nil || sc != -1 {
		t.Fatalf("first limited scamalytics = (%d, %v), want (-1, nil)", sc, err)
	}
	if sc, err := queryScamalyticsScoreErr(context.Background(), scamCli, ipLimited); err != nil || sc != -1 {
		t.Fatalf("second limited scamalytics = (%d, %v), want (-1, nil)", sc, err)
	}
	if sc, err := queryScamalyticsScoreErr(context.Background(), scamCli, ipHealthy); err != nil || sc != 12 {
		t.Fatalf("healthy scamalytics = (%d, %v), want (12, nil)", sc, err)
	}
	if got := scamHits.Load(); got != 2 {
		t.Fatalf("scamalytics hits = %d, want 2 (second call for limited IP skipped)", got)
	}

	var sfsHits atomic.Int32
	sfsCli := &http.Client{Transport: batch3RoundTripFunc(func(req *http.Request) (*http.Response, error) {
		sfsHits.Add(1)
		if strings.Contains(req.URL.RawQuery, ipLimited) {
			return batch3Resp(http.StatusTooManyRequests, "limit", map[string]string{"Retry-After": "60"}), nil
		}
		return batch3Resp(http.StatusOK, `{"success":1,"ip":{"value":"`+ipHealthy+`","appears":0,"frequency":0}}`, nil), nil
	})}
	if res, err := queryStopForumSpamErr(context.Background(), sfsCli, ipLimited); err != nil || res.ok {
		t.Fatalf("first limited sfs = (%+v, %v), want (!ok, nil)", res, err)
	}
	if res, err := queryStopForumSpamErr(context.Background(), sfsCli, ipLimited); err != nil || res.ok {
		t.Fatalf("second limited sfs = (%+v, %v), want (!ok, nil)", res, err)
	}
	if res, err := queryStopForumSpamErr(context.Background(), sfsCli, ipHealthy); err != nil || !res.ok {
		t.Fatalf("healthy sfs = (%+v, %v), want (ok, nil)", res, err)
	}
	if got := sfsHits.Load(); got != 2 {
		t.Fatalf("stopforumspam hits = %d, want 2 (second call for limited IP skipped)", got)
	}

	var ipinfoHits atomic.Int32
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host == "ipinfo.test" {
			ipinfoHits.Add(1)
			if strings.Contains(r.URL.Path, ipLimited) {
				w.Header().Set("Retry-After", "60")
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = w.Write([]byte(`{"status":429}`))
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"ip":"` + ipHealthy + `","country":"US","org":"AS64500 Test"}`))
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	addr := srv.Listener.Addr().String()
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		},
	}
	defer tr.CloseIdleConnections()

	// First call for ipLimited records 429 cooldown.
	_ = (&SharedEnv{
		BaseTransport: tr,
		LandingIP:     ipLimited,
		IPApiURL:      "off",
		IPHTTPSURL:    "https://ipinfo.test/{ip}/json",
	}).buildIPProfile(context.Background())
	// Second call for ipLimited skips ipinfo.test.
	_ = (&SharedEnv{
		BaseTransport: tr,
		LandingIP:     ipLimited,
		IPApiURL:      "off",
		IPHTTPSURL:    "https://ipinfo.test/{ip}/json",
	}).buildIPProfile(context.Background())
	// Healthy IP still hits ipinfo.test.
	profHealthy := (&SharedEnv{
		BaseTransport: tr,
		LandingIP:     ipHealthy,
		IPApiURL:      "off",
		IPHTTPSURL:    "https://ipinfo.test/{ip}/json",
	}).buildIPProfile(context.Background())
	if !profHealthy.HasIPInfo {
		t.Fatalf("expected healthy IP to succeed on ipinfo.test, got %+v", profHealthy)
	}
	if got := ipinfoHits.Load(); got != 2 {
		t.Fatalf("ipinfo hits = %d, want 2 (second call for limited IP skipped)", got)
	}
}
