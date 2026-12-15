package unlock

import (
	"context"
	"io"
	"net/http"
	"testing"
	"time"
)

// Characterization only: conflicting sources must not mix fields from two IPs.
// With no known landing IP, the selected source is currently response-order dependent.
func TestUnknownLandingIPWithConflictingSources(t *testing.T) {
	for _, pureFirst := range []bool{true, false} {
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
		p := env.buildIPProfile(context.Background())
		switch p.IP {
		case "203.0.113.10":
			if !p.HasIPPure || p.HasIPAPI || p.LandingCountry != "US" {
				t.Errorf("mixed sources: %+v", p)
			}
		case "203.0.113.20":
			if p.HasIPPure || !p.HasIPAPI || p.LandingCountry != "JP" {
				t.Errorf("mixed sources: %+v", p)
			}
		default:
			t.Errorf("unexpected profile: %+v", p)
		}
		t.Logf("pureFirst=%v selected=%s", pureFirst, p.IP)
	}
}
