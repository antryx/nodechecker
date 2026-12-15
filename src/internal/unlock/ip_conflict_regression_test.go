package unlock

import (
	"context"
	"io"
	"net/http"
	"testing"
	"time"
)

func TestUnknownLandingIPWithConflictingSourcesIsUncertain(t *testing.T) {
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
		if p.IP != "" || p.Attribution != "-" || p.PrimaryType != "-" {
			t.Errorf("pureFirst=%v: conflicting unknown exits should not select a winner: %+v", pureFirst, p)
		}
	}
}
