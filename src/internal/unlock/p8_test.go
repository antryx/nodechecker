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
		res := detectIPAnon(context.Background(), &SharedEnv{ipProfileData: p})
		if res.RawValue != "未核全" || res.Reason != "risk_source_missing" || res.Evidence == "" {
			t.Fatalf("expected 未核全 with risk_source_missing, got %+v", res)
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
		res := detectIPAnon(context.Background(), &SharedEnv{ipProfileData: p})
		if res.RawValue != "未核全" || res.Reason != "risk_partial" || !strings.Contains(res.Evidence, "ip-api(proxy=false)") {
			t.Fatalf("expected 未核全 with ip-api(proxy=false) evidence, got %+v", res)
		}
	})

	t.Run("ippure_fraud_zero_records_evidence", func(t *testing.T) {
		p := &IPProfile{IP: "198.51.100.83", LandingCountry: "US", WHOISCountry: "US", HasWHOIS: true, HasIPPure: true, FraudScore: 0}
		EvaluateCleanIPModel(p)
		res := detectIPAnon(context.Background(), &SharedEnv{ipProfileData: p})
		if res.RawValue != "未核全" || !strings.Contains(res.Evidence, "ippure(fraud=0)") {
			t.Fatalf("expected 未核全 with ippure(fraud=0) evidence, got %+v", res)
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

	t.Run("infra_cdn_with_high_fraud_and_proxy_reports_infra_exempt", func(t *testing.T) {
		p := &IPProfile{
			IP: "104.28.0.2", ASN: 13335, ASOrg: "Cloudflare Inc",
			HasIPPure: true, FraudScore: 89, HasIPAPI: true, HasIPAPIRisk: true, RawProxy: true,
		}
		EvaluateCleanIPModel(p)
		res := detectIPAbuse(context.Background(), &SharedEnv{ipProfileData: p})
		if res.RawValue != "无" || res.Reason != "infra_exempt" ||
			!strings.Contains(res.Evidence, "基础设施单列") ||
			!strings.Contains(res.Evidence, "ippure(fraud=89)") ||
			!strings.Contains(res.Evidence, "ip-api(proxy=true)") {
			t.Fatalf("expected infra_exempt with risk details, got %+v", res)
		}
	})

	t.Run("infra_cdn_without_numeric_risk_reports_infra_exempt", func(t *testing.T) {
		p := &IPProfile{
			IP: "104.28.0.3", ASN: 13335, ASOrg: "Cloudflare Inc",
			HasIPPure: true, FraudScore: -1,
		}
		EvaluateCleanIPModel(p)
		res := detectIPAbuse(context.Background(), &SharedEnv{ipProfileData: p})
		if res.RawValue != "无" || res.Reason != "infra_exempt" || !strings.Contains(res.Evidence, "infra(CDN)") {
			t.Fatalf("expected infra_exempt for bare CDN, got %+v", res)
		}
	})

	t.Run("infra_cdn_with_clean_risk_sources_stays_risk_clear", func(t *testing.T) {
		p := &IPProfile{
			IP: "104.28.0.4", ASN: 13335, ASOrg: "Cloudflare Inc",
			HasIPPure: true, FraudScore: 0, HasIPAPI: true, HasIPAPIRisk: true, RawProxy: false,
		}
		EvaluateCleanIPModel(p)
		res := detectIPAbuse(context.Background(), &SharedEnv{ipProfileData: p})
		if res.RawValue != "无" || res.Reason != "risk_clear" || !strings.Contains(res.Evidence, "风险源确认无命中") {
			t.Fatalf("expected risk_clear for clean CDN, got %+v", res)
		}
	})
}
