package unlock

import (
	"context"
	"io"
	"net/http"
	"sync/atomic"
	"testing"
	"time"
)

// With no independently known exit IP, conflicting self-checks cannot establish
// which address belongs to the node. The result must not depend on response order.
func TestUnknownLandingIPWithConflictingSources(t *testing.T) {
	for _, pureFirst := range []bool{true, false} {
		t.Run(map[bool]string{true: "pure_first", false: "api_first"}[pureFirst], func(t *testing.T) {
			var sourceCalls, otherCalls atomic.Int32
			tr := newRoutedTLSTransport(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch r.Host {
				case "my.ippure.com":
					sourceCalls.Add(1)
					if !pureFirst {
						time.Sleep(100 * time.Millisecond)
					}
					_, _ = io.WriteString(w, `{"ip":"203.0.113.10","countryCode":"US","isResidential":true}`)
				case "ipapi.test":
					sourceCalls.Add(1)
					if pureFirst {
						time.Sleep(100 * time.Millisecond)
					}
					_, _ = io.WriteString(w, `{"status":"success","query":"203.0.113.20","countryCode":"JP","hosting":true}`)
				default:
					otherCalls.Add(1)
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
				{"网段特征", detectIPSubnet, "未知"},
				{"匿名属性", detectIPAnon, "-"},
				{"滥用信号", detectIPAbuse, "-"},
				{"核验覆盖", detectIPCoverage, "-"},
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
			if sourceCalls.Load() != 2 || otherCalls.Load() != 0 {
				t.Errorf("conflict must be shared across columns and must not trigger follow-up queries: source=%d other=%d", sourceCalls.Load(), otherCalls.Load())
			}
		})
	}
}

func TestIPSourceConflictBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name, target, pureIP, apiIP, infoIP string
		conflict                            bool
		pure, api, info                     bool
	}{
		{"ipinfo_disagrees", "", "203.0.113.10", "203.0.113.10", "203.0.113.20", true, false, false, false},
		{"known_landing_wins", "203.0.113.10", "203.0.113.20", "203.0.113.10", "203.0.113.10", false, false, true, true},
		{"mapped_v4_matches", "", "::ffff:203.0.113.10", "203.0.113.10", "", false, true, true, false},
		{"invalid_source_ignored", "", "invalid", "203.0.113.10", "", false, false, true, false},
		{"single_source", "", "203.0.113.10", "", "", false, true, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr := newRoutedTLSTransport(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				switch r.Host {
				case "my.ippure.com":
					_, _ = io.WriteString(w, `{"ip":"`+tc.pureIP+`","countryCode":"US","isResidential":true}`)
				case "ipapi.test":
					_, _ = io.WriteString(w, `{"status":"success","query":"`+tc.apiIP+`","countryCode":"US"}`)
				case "ipinfo.test":
					_, _ = io.WriteString(w, `{"ip":"`+tc.infoIP+`","country":"US"}`)
				case "stat.ripe.net":
					_, _ = io.WriteString(w, `{"data":{"records":[[{"key":"country","value":"US"}]]}}`)
				default:
					w.WriteHeader(http.StatusServiceUnavailable)
				}
			}))
			env := &SharedEnv{BaseTransport: tr, LandingIP: tc.target, IPApiURL: "https://ipapi.test/json", IPHTTPSURL: "https://ipinfo.test/json"}
			p := env.buildIPProfile(context.Background())
			if p.SourceConflict != tc.conflict || p.HasIPPure != tc.pure || p.HasIPAPI != tc.api || p.HasIPInfo != tc.info {
				t.Fatalf("unexpected source selection: %+v", p)
			}
			if tc.target != "" && p.IP != tc.target {
				t.Fatalf("known target replaced: %+v", p)
			}
		})
	}
}
