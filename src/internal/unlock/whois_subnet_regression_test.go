package unlock

import (
	"context"
	"fmt"
	"net/http"
	"sync/atomic"
	"testing"
)

func TestWHOISDistinctAssignmentsInSamePrefix(t *testing.T) {
	for _, ips := range [][]string{{"198.51.100.10", "198.51.100.200"}, {"2001:db8:1234::1", "2001:db8:1234:1::1"}} {
		t.Run(ips[0], func(t *testing.T) {
			for _, ip := range ips {
				key := whoisPrefixKey(ip)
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
