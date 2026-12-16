package unlock

import (
	"context"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestP8RiskEvidenceMissingFieldsStayDash(t *testing.T) {
	clearCaches := func(ip string) {
		ipapiCooldowns.Delete(ip)
		ipProfileCache.Delete(ip + "|US")
	}

	t.Run("ip_api_missing_proxy_field", func(t *testing.T) {
		const ip = "198.51.100.81"
		clearCaches(ip)
		t.Cleanup(func() { clearCaches(ip) })
		tr := newRoutedTLSTransport(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.Host {
			case "my.ippure.com":
				_, _ = io.WriteString(w, `{"ip":"`+ip+`","countryCode":"US","isResidential":false}`)
			case "ipapi.test":
				_, _ = io.WriteString(w, `{"status":"success","query":"`+ip+`","countryCode":"US","isp":"Example ISP"}`)
			case "stat.ripe.net":
				_, _ = io.WriteString(w, `{"data":{"records":[[{"key":"country","value":"US"}]]}}`)
			default:
				w.WriteHeader(http.StatusServiceUnavailable)
			}
		}))
		env := &SharedEnv{BaseTransport: tr, LandingIP: ip, LandingCountry: "US", IPApiURL: "https://ipapi.test/json", IPHTTPSURL: "off"}
		p := env.buildIPProfile(context.Background())
		if !p.HasIPPure || !p.HasIPAPI {
			t.Fatalf("expected HasIPPure & HasIPAPI true, got %+v", p)
		}
		if p.HasIPAPIRisk {
			t.Fatalf("expected HasIPAPIRisk false when proxy field omitted, got %+v", p)
		}
		res := detectIPBadges(context.Background(), &SharedEnv{ipProfileData: p})
		if res.RawValue != "-" || res.Reason != "risk_source_missing" || res.Evidence == "" {
			t.Fatalf("expected '-' with risk_source_missing, got %+v", res)
		}
	})

	t.Run("ip_api_proxy_false_records_evidence", func(t *testing.T) {
		const ip = "198.51.100.82"
		clearCaches(ip)
		t.Cleanup(func() { clearCaches(ip) })
		tr := newRoutedTLSTransport(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.Host {
			case "ipapi.test":
				_, _ = io.WriteString(w, `{"status":"success","query":"`+ip+`","countryCode":"US","proxy":false,"hosting":true,"mobile":false}`)
			case "stat.ripe.net":
				_, _ = io.WriteString(w, `{"data":{"records":[[{"key":"country","value":"US"}]]}}`)
			default:
				w.WriteHeader(http.StatusServiceUnavailable)
			}
		}))
		env := &SharedEnv{BaseTransport: tr, LandingIP: ip, LandingCountry: "US", IPApiURL: "https://ipapi.test/json", IPHTTPSURL: "off"}
		p := env.buildIPProfile(context.Background())
		if !p.HasIPAPIRisk || !p.RawHosting || p.RawProxy {
			t.Fatalf("unexpected ip-api risk flags: %+v", p)
		}
		res := detectIPBadges(context.Background(), &SharedEnv{ipProfileData: p})
		if res.RawValue != "无" || res.Reason != "risk_clear" || !strings.Contains(res.Evidence, "ip-api(proxy=false)") {
			t.Fatalf("expected 无 with ip-api(proxy=false) evidence, got %+v", res)
		}
	})

	t.Run("ippure_fraud_zero_records_evidence", func(t *testing.T) {
		p := &IPProfile{IP: "198.51.100.83", LandingCountry: "US", WHOISCountry: "US", HasWHOIS: true, HasIPPure: true, FraudScore: 0}
		EvaluateCleanIPModel(p)
		res := detectIPBadges(context.Background(), &SharedEnv{ipProfileData: p})
		if res.RawValue != "无" || !strings.Contains(res.Evidence, "ippure(fraud=0)") {
			t.Fatalf("expected 无 with ippure(fraud=0) evidence, got %+v", res)
		}
	})

	t.Run("ip_api_malformed_json_200_ignored", func(t *testing.T) {
		const ip = "198.51.100.84"
		clearCaches(ip)
		t.Cleanup(func() { clearCaches(ip) })
		tr := newRoutedTLSTransport(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Host == "ipapi.test" {
				_, _ = io.WriteString(w, `{not-json`)
				return
			}
			w.WriteHeader(http.StatusServiceUnavailable)
		}))
		env := &SharedEnv{BaseTransport: tr, LandingIP: ip, LandingCountry: "US", IPApiURL: "https://ipapi.test/json", IPHTTPSURL: "off"}
		p := env.buildIPProfile(context.Background())
		if p.HasIPAPI || p.HasIPAPIRisk {
			t.Fatalf("malformed 200 JSON must not mark ip-api valid: %+v", p)
		}
	})

	t.Run("ip_api_malformed_json_429_still_cools_down", func(t *testing.T) {
		const ip = "198.51.100.85"
		clearCaches(ip)
		t.Cleanup(func() { clearCaches(ip) })
		tr := newRoutedTLSTransport(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Host == "ipapi.test" {
				w.Header().Set("X-Ttl", "30")
				w.WriteHeader(http.StatusTooManyRequests)
				_, _ = io.WriteString(w, `rate limited`)
				return
			}
			w.WriteHeader(http.StatusServiceUnavailable)
		}))
		env := &SharedEnv{BaseTransport: tr, LandingIP: ip, LandingCountry: "US", IPApiURL: "https://ipapi.test/json", IPHTTPSURL: "off"}
		_ = env.buildIPProfile(context.Background())
		if !ipapiCoolingDown(ip) {
			t.Fatalf("expected 429 non-JSON response to trigger per-IP cooldown")
		}
	})
}
