package unlock

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDisneyDeviceEvidence(t *testing.T) {
	assertion := strings.Repeat("a", 32)
	refresh := strings.Repeat("r", 32)
	for _, tc := range []struct {
		name, token, graph string
		status             int
		want               Status
		wantReason         string
	}{
		{"supported", `{"refresh_token":"` + refresh + `"}`, `{"extensions":{"sdk":{"session":{"inSupportedLocation":true,"location":{"countryCode":"JP"}}}}}`, 200, StatusUnlocked, "disney_session_ok"},
		{"not supported", `{"refresh_token":"` + refresh + `"}`, `{"extensions":{"sdk":{"session":{"inSupportedLocation":false,"location":{"countryCode":"RU"}}}}}`, 200, StatusLocked, "region_blocked"},
		{"not supported without country stays uncertain", `{"refresh_token":"` + refresh + `"}`, `{"extensions":{"sdk":{"session":{"inSupportedLocation":false}}}}`, 200, StatusError, "no_region"},
		{"explicit forbidden", `{"errors":[{"code":"forbidden-location"}]}`, "", 400, StatusLocked, "forbidden_location"},
		{"generic forbidden", `Forbidden`, "", 403, StatusError, "forbidden_ambiguous"},
		{"challenge with marker", `Just a moment cf_chl forbidden-location`, "", 403, StatusError, "challenge"},
		{"rate limited with marker", `forbidden-location`, "", 429, StatusError, "rate_limited"},
		{"missing field", `{"refresh_token":"` + refresh + `"}`, `{"extensions":{"sdk":{"session":{"location":{"countryCode":"JP"}}}}}`, 200, StatusError, ""},
		{"graphql errors", `{"refresh_token":"` + refresh + `"}`, `{"errors":[{}],"extensions":{"sdk":{"session":{"inSupportedLocation":true,"location":{"countryCode":"JP"}}}}}`, 200, StatusError, "region_conflict"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				key := r.Host + " " + r.URL.Path
				switch key {
				case "www.disneyplus.com /":
					io.WriteString(w, `<html><head><title>Disney+</title></head><body></body></html>`)
				case "disney.api.edge.bamgrid.com /devices":
					io.WriteString(w, `{"assertion":"`+assertion+`"}`)
				case "disney.api.edge.bamgrid.com /token":
					w.WriteHeader(tc.status)
					io.WriteString(w, tc.token)
				case "disney.api.edge.bamgrid.com /graph/v1/device/graphql":
					raw, _ := io.ReadAll(r.Body)
					if strings.Contains(string(raw), `"registerDevice"`) {
						// 强制走传统 /devices -> /token -> refreshToken 回退腿。
						w.WriteHeader(http.StatusBadRequest)
						io.WriteString(w, `{"errors":[{"message":"validation","extensions":{"code":"GRAPHQL_VALIDATION_FAILED"}}]}`)
						return
					}
					io.WriteString(w, tc.graph)
				default:
					t.Errorf("unexpected endpoint %s", key)
				}
			}))
			defer srv.Close()
			tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "tcp", srv.Listener.Addr().String())
			}}
			defer tr.CloseIdleConnections()
			got := detectDisney(context.Background(), &SharedEnv{BaseTransport: tr, LandingCountry: "CN"})
			if got.Status != tc.want {
				t.Fatalf("got %+v want %v", got, tc.want)
			}
			if tc.wantReason != "" && got.Reason != tc.wantReason {
				t.Fatalf("reason=%q want %q (%+v)", got.Reason, tc.wantReason, got)
			}
			for _, secret := range []string{assertion, refresh} {
				if strings.Contains(got.Evidence, secret) || (got.Err != nil && strings.Contains(got.Err.Error(), secret)) {
					t.Fatalf("ephemeral token leaked: %+v", got)
				}
			}
		})
	}
}

func TestNetflixAmbiguousPage(t *testing.T) {
	for _, body := range []string{"", "available title", "<html>Just a moment... cf_chl</html>", "not available"} {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, body) }))
		tr := srv.Client().Transport.(*http.Transport).Clone()
		addr := strings.TrimPrefix(srv.URL, "https://")
		tr.DialContext = func(ctx context.Context, network, host string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, addr)
		}
		got := detectNetflix(context.Background(), &SharedEnv{BaseTransport: tr})
		tr.CloseIdleConnections()
		srv.Close()
		if got.Status != StatusError {
			t.Errorf("body %q got %+v", body, got)
		}
	}
}

func TestNetflixTieredOriginalsOnly(t *testing.T) {
	okBody := func(id string) string {
		return `<head><meta property="og:title" content="Show ` + id + `"><meta property="og:url" content="https://www.netflix.com/title/` + id + `"></head><body>` + id + `</body>`
	}
	for _, tc := range []struct {
		name                     string
		licensed, selfMade, area string
		wantStatus               Status
		wantNote                 string
	}{
		{"licensed unavailable self-made ok", "Oh no!", okBody("80197526"), "Oh no!", StatusUnlocked, "仅自制"},
		{"licensed forbidden self-made ok", "nsez-403", okBody("80197526"), "nsez-403", StatusUnlocked, "仅自制"},
		{"all forbidden", "nsez-403", "nsez-403", "nsez-403", StatusLocked, ""},
		{"all unavailable no forbidden marker", "Oh no!", "Oh no!", "Oh no!", StatusError, ""},
		{"licensed ok fast path", okBody("70143836"), "Oh no!", "Oh no!", StatusUnlocked, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch {
				case strings.HasSuffix(r.URL.Path, "70143836") || strings.HasSuffix(r.URL.Path, "81280792"):
					io.WriteString(w, tc.licensed)
				case strings.HasSuffix(r.URL.Path, "80197526"):
					io.WriteString(w, tc.selfMade)
				default:
					io.WriteString(w, tc.area)
				}
			}))
			defer srv.Close()
			tr := srv.Client().Transport.(*http.Transport).Clone()
			tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
			addr := strings.TrimPrefix(srv.URL, "https://")
			tr.DialContext = func(ctx context.Context, network, host string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, addr)
			}
			defer tr.CloseIdleConnections()
			got := detectNetflix(context.Background(), &SharedEnv{BaseTransport: tr})
			if got.Status != tc.wantStatus || got.Note != tc.wantNote {
				t.Fatalf("got %+v want status %v note %q", got, tc.wantStatus, tc.wantNote)
			}
		})
	}
}
