package unlock

import (
	"context"
	"fmt"
	"net/http"
	"sync/atomic"
	"testing"
)

func TestWHOISCountryFallbackRequiresRangeRecord(t *testing.T) {
	t.Run("contact_country_is_not_registration_country", func(t *testing.T) {
		tr := newRoutedTLSTransport(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"data":{"records":[[{"key":"country","value":"DE"}],[{"key":"inetnum","value":"192.0.2.0/24"},{"key":"descr","value":"Specific assignment"}]]}}`))
		}))
		country, name, descr := queryRIPEStatWHOIS(context.Background(), &http.Client{Transport: tr}, "192.0.2.1")
		if country != "" || name != "" || descr != "Specific assignment" {
			t.Fatalf("unrelated country leaked into registration data: country=%q name=%q descr=%q", country, name, descr)
		}
	})

	t.Run("parent_range_country_is_retained", func(t *testing.T) {
		tr := newRoutedTLSTransport(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = w.Write([]byte(`{"data":{"records":[[{"key":"inetnum","value":"192.0.2.0/24"},{"key":"country","value":"US"},{"key":"netname","value":"PARENT"},{"key":"descr","value":"Parent range"}]],[{"key":"inetnum","value":"192.0.2.0/25"},{"key":"netname","value":"CHILD"}]]}}`))
		}))
		country, name, descr := queryRIPEStatWHOIS(context.Background(), &http.Client{Transport: tr}, "192.0.2.1")
		if country != "US" || name != "CHILD" || descr != "Parent range" {
			t.Fatalf("valid parent registration fallback changed: country=%q name=%q descr=%q", country, name, descr)
		}
	})
}

func TestWHOISDistinctAssignmentsInSamePrefix(t *testing.T) {
	for _, ips := range [][]string{{"198.51.100.10", "198.51.100.200"}, {"2001:db8:1234::1", "2001:db8:1234:1::1"}} {
		t.Run(ips[0], func(t *testing.T) {
			for _, ip := range ips {
				key := whoisCacheKey(ip)
				ripeWHOISCache.Delete(key)
				t.Cleanup(func() { ripeWHOISCache.Delete(key) })
			}
			var hits atomic.Int32
			tr := newRoutedTLSTransport(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hits.Add(1)
				country, name := "US", "FIRST-NET"
				if r.URL.Query().Get("resource") == ips[1] {
					country, name = "JP", "SECOND-NET"
				}
				fmt.Fprintf(w, `{"data":{"records":[[{"key":"inetnum","value":"specific assignment"},{"key":"country","value":%q},{"key":"netname","value":%q}]]}}`, country, name)
			}))
			cli := &http.Client{Transport: tr}
			c1, n1, _ := cachedQueryRIPEStatWHOIS(context.Background(), nil, cli, ips[0])
			c2, n2, _ := cachedQueryRIPEStatWHOIS(context.Background(), nil, cli, ips[1])
			if c1 != "US" || n1 != "FIRST-NET" || c2 != "JP" || n2 != "SECOND-NET" || hits.Load() != 2 {
				t.Fatalf("distinct assignments: first=(%s,%s), second=(%s,%s), hits=%d", c1, n1, c2, n2, hits.Load())
			}
		})
	}
}
