package unlock

import (
	"context"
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

