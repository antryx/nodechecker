package unlock

import (
	"context"
	"io"
	"net/http"
	"testing"
	"time"
)

// With no independently known exit IP, conflicting self-checks cannot establish
// which address belongs to the node. The result must not depend on response order.
func TestUnknownLandingIPWithConflictingSources(t *testing.T) {
	for _, pureFirst := range []bool{true, false} {
		t.Run(map[bool]string{true: "pure_first", false: "api_first"}[pureFirst], func(t *testing.T) {
			tr := newRoutedTLSTransport(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.Host {
				case "my.ippure.com":
					if !pureFirst {
						time.Sleep(100 * time.Millisecond)
					}
					_, _ = io.WriteString(w, `{"ip":"203.0.113.10","countryCode":"US","isResidential":true}`)
				case "ipapi.test":
					if pureFirst {
						time.Sleep(100 * time.Millisecond)
					}
					_, _ = io.WriteString(w, `{"status":"success","query":"203.0.113.20","countryCode":"JP","hosting":true}`)
				default:
					w.WriteHeader(http.StatusServiceUnavailable)
				}
			}))
			env := &SharedEnv{BaseTransport: tr, IPApiURL: "https://ipapi.test/json", IPHTTPSURL: "off"}
			ctx := context.Background()
			for _, tc := range []struct {
				name string
				get  func(context.Context, *SharedEnv) Result
				want string
			}{
				{"核心归属", detectIPNative, "未知"},
				{"接入用途", detectIPUsage, "未知"},
				{"IP标签", detectIPBadges, "-"},
			} {
				got := tc.get(ctx, env)
				if got.RawValue != tc.want || got.Reason != "ip_source_conflict" {
					t.Errorf("%s: got %+v, want %q with conflict reason", tc.name, got, tc.want)
				}
			}
			p := env.getOrFetchIPProfile(ctx)
			if p.IP != "" || p.HasIPPure || p.HasIPAPI || p.FraudScore != -1 {
				t.Errorf("conflicting data must not be attributed to either IP: %+v", p)
			}
		})
	}
}
