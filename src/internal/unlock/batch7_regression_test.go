package unlock

import (
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestIPProfilePriorityIndependentOfResponseOrder(t *testing.T) {
	orders := [][]string{
		{"my.ippure.com", "ipapi.test", "ipinfo.test"},
		{"my.ippure.com", "ipinfo.test", "ipapi.test"},
		{"ipapi.test", "my.ippure.com", "ipinfo.test"},
		{"ipapi.test", "ipinfo.test", "my.ippure.com"},
		{"ipinfo.test", "my.ippure.com", "ipapi.test"},
		{"ipinfo.test", "ipapi.test", "my.ippure.com"},
	}
	for _, order := range orders {
		t.Run(strings.Join(order, "-"), func(t *testing.T) {
			tr := newRoutedTLSTransport(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				for i, host := range order {
					if r.Host == host {
						time.Sleep(time.Duration(i) * 50 * time.Millisecond)
					}
				}
				switch r.Host {
				case "my.ippure.com":
					_, _ = io.WriteString(w, `{"ip":"203.0.113.123","countryCode":"TW","asn":111,"asOrganization":"Pure Org"}`)
				case "ipapi.test":
					_, _ = io.WriteString(w, `{"status":"success","query":"203.0.113.123","countryCode":"US","as":"AS222 API Org","org":"API Org","isp":"API ISP"}`)
				case "ipinfo.test":
					_, _ = io.WriteString(w, `{"ip":"203.0.113.123","country":"DE","org":"AS333 Info Org"}`)
				default:
					w.WriteHeader(http.StatusServiceUnavailable)
				}
			}))
			env := &SharedEnv{BaseTransport: tr, LandingIP: "203.0.113.123", IPApiURL: "https://ipapi.test/json", IPHTTPSURL: "https://ipinfo.test/json"}
			p := env.buildIPProfile(context.Background())
			if p.LandingCountry != "TW" || p.ASN != 111 || p.ASOrg != "Pure Org" || p.OrgName != "API Org" || p.ISPName != "API ISP" {
				t.Fatalf("order-dependent fields: %+v", p)
			}
		})
	}
}

func TestIPAPIOffAndDirectWHOISIgnoresSystemProxy(t *testing.T) {
	var apiHits atomic.Int32
	tr := newRoutedTLSTransport(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host == "ip-api.com" || r.Host == "off" {
			apiHits.Add(1)
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	env := &SharedEnv{BaseTransport: tr, IPApiURL: "off", IPHTTPSURL: "off"}
	p := env.buildIPProfile(context.Background())
	if apiHits.Load() != 0 || p.HasIPAPI {
		t.Fatalf("disabled ip-api was queried: %d %+v", apiHits.Load(), p)
	}
	direct, ok := directWHOISClient.Transport.(*directOriginTransport)
	if !ok || direct.base.Proxy != nil {
		t.Fatal("direct WHOIS client must not use environment proxy")
	}
}

func TestDoRequestReadRejectsCorruptGzip(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		_, _ = io.WriteString(w, "not a gzip stream")
	}))
	defer srv.Close()
	status, body, _, err := doRequestRead(context.Background(), srv.Client(), http.MethodGet, srv.URL, nil, nil, 1024)
	if status != http.StatusOK || err == nil || len(body) != 0 {
		t.Fatalf("corrupt gzip not rejected: status=%d body=%q err=%v", status, body, err)
	}
}

func TestNetflixGzipContentLengthIsNotDecodedLength(t *testing.T) {
	plain := `<html><head><meta property="og:title" content="Show"><meta property="og:url" content="https://www.netflix.com/title/70143836"></head><body>` +
		strings.Repeat("x", 100*1024) + `This title isn't available to watch in your country.</body></html>`
	var compressed bytes.Buffer
	gz := gzip.NewWriter(&compressed)
	if _, err := gz.Write([]byte(plain)); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	env, cleanup := netflixTestEnv(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		w.Header().Set("Content-Length", fmt.Sprint(compressed.Len()))
		_, _ = w.Write(compressed.Bytes())
	})
	defer cleanup()
	p := probeNetflixTitle(context.Background(), env.NewClient(3), netflixTitleSpec{id: "70143836", kind: netflixLicensedTitle})
	if p.status != http.StatusNotFound || p.code != "country_unavailable" {
		t.Fatalf("negative marker beyond compressed length missed: %+v", p)
	}
}

func TestNetflixStrongMarkerDoesNotHideLaterRestriction(t *testing.T) {
	body := `<head><meta property="og:title" content="Show"><meta property="og:url" content="https://www.netflix.com/title/70143836"></head><body><div data-uia="episodes">S1</div>` +
		strings.Repeat("x", minNetflixPositiveScan+64*1024) + `This title isn't available to watch in your country.</body></html>`
	env, cleanup := netflixTestEnv(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, body)
	})
	defer cleanup()
	p := probeNetflixTitle(context.Background(), env.NewClient(3), netflixTitleSpec{id: "70143836", kind: netflixLicensedTitle})
	if p.status != http.StatusNotFound || p.code != "country_unavailable" {
		t.Fatalf("late negative evidence missed: %+v", p)
	}
}

func TestNetflixTruncatedStrongMarkerIsUncertain(t *testing.T) {
	body := `<head><meta property="og:title" content="Show"><meta property="og:url" content="https://www.netflix.com/title/70143836"></head><body><div data-uia="episodes">S1</div>` + strings.Repeat("x", maxNetflixBody)
	code, status, _, _, stop := netflixBufferVerdict([]byte(body), "70143836", http.StatusOK, true, true)
	if !stop || status != 0 || code != "truncated" {
		t.Fatalf("incomplete positive must be uncertain: %s %d %v", code, status, stop)
	}
}

func TestNetflixGzipInvalidChecksumNotPositive(t *testing.T) {
	plain := `<html><head><meta property="og:title" content="Show"><meta property="og:url" content="https://www.netflix.com/title/70143836"></head><body><div data-uia="episodes">S1</div></body></html>`
	var compressed bytes.Buffer
	gz := gzip.NewWriter(&compressed)
	if _, err := gz.Write([]byte(plain)); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	damaged := append([]byte(nil), compressed.Bytes()...)
	damaged[len(damaged)-8] ^= 1
	env, cleanup := netflixTestEnv(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		_, _ = w.Write(damaged)
	})
	defer cleanup()
	p := probeNetflixTitle(context.Background(), env.NewClient(3), netflixTitleSpec{id: "70143836", kind: netflixLicensedTitle})
	if p.status == http.StatusOK || p.code != "read_error" || p.err == nil {
		t.Fatalf("corrupt gzip checksum accepted: %+v", p)
	}
}
