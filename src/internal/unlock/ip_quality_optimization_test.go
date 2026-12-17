package unlock

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
)

func TestScamalyticsSeparatedFromIPPure(t *testing.T) {
	t.Run("scamalytics_zero_fallback_not_mislabeled_as_ippure", func(t *testing.T) {
		const ip = "198.51.100.101"
		ipapiCooldowns.Delete(ip)
		ipProfileCache.Delete(ip + "|US")
		resetTorExitListCache()
		t.Cleanup(func() {
			ipapiCooldowns.Delete(ip)
			ipProfileCache.Delete(ip + "|US")
			resetTorExitListCache()
		})
		tr := newRoutedTLSTransport(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.Host {
			case "scamalytics.com":
				_, _ = io.WriteString(w, `{"score":"0"}`)
			case "stat.ripe.net":
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"data":{"records":[[{"key":"country","value":"US"}]]}}`)
			default:
				w.WriteHeader(http.StatusServiceUnavailable)
			}
		}))
		env := &SharedEnv{BaseTransport: tr, LandingIP: ip, LandingCountry: "US", IPApiURL: "off", IPHTTPSURL: "off"}
		p := env.buildIPProfile(context.Background())
		if p.FraudScore != -1 || !p.HasScamalytics || p.ScamalyticsScore != 0 {
			t.Fatalf("expected IPPure FraudScore=-1 and ScamalyticsScore=0, got %+v", p)
		}
		res := detectIPBadges(context.Background(), &SharedEnv{ipProfileData: p})
		if res.RawValue != "无" || res.Reason != "risk_clear" {
			t.Fatalf("expected risk_clear, got %+v", res)
		}
		if strings.Contains(res.Evidence, "ippure(") || !strings.Contains(res.Evidence, "scamalytics(fraud=0)") || !strings.Contains(res.Evidence, "sources=1, flagged=0") {
			t.Fatalf("unexpected evidence: %q", res.Evidence)
		}
	})

	t.Run("both_ippure_and_scamalytics_preserved_independently", func(t *testing.T) {
		const ip = "198.51.100.102"
		ipProfileCache.Delete(ip + "|US")
		resetTorExitListCache()
		t.Cleanup(func() {
			ipProfileCache.Delete(ip + "|US")
			resetTorExitListCache()
		})
		tr := newRoutedTLSTransport(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.Host {
			case "my.ippure.com":
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"ip":"`+ip+`","countryCode":"US","fraudScore":92,"isResidential":false}`)
			case "scamalytics.com":
				_, _ = io.WriteString(w, `Fraud Score: 0`)
			case "stat.ripe.net":
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"data":{"records":[[{"key":"country","value":"US"}]]}}`)
			default:
				w.WriteHeader(http.StatusServiceUnavailable)
			}
		}))
		env := &SharedEnv{BaseTransport: tr, LandingIP: ip, LandingCountry: "US", IPApiURL: "off", IPHTTPSURL: "off"}
		p := env.buildIPProfile(context.Background())
		if p.FraudScore != 92 || !p.HasScamalytics || p.ScamalyticsScore != 0 {
			t.Fatalf("expected both scores preserved, got %+v", p)
		}
		res := detectIPBadges(context.Background(), &SharedEnv{ipProfileData: p})
		if res.RawValue != "高欺诈分" {
			t.Fatalf("solo IPPure 92 contradicted by Scamalytics 0 should be 高欺诈分, got %+v", res)
		}
		if !strings.Contains(res.Evidence, "ippure(fraud=92)") || !strings.Contains(res.Evidence, "scamalytics(fraud=0)") || !strings.Contains(res.Evidence, "sources=2, flagged=1") {
			t.Fatalf("unexpected evidence: %q", res.Evidence)
		}
	})

	t.Run("scamalytics_out_of_range_ignored", func(t *testing.T) {
		tr := newRoutedTLSTransport(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, `{"score":"150"}`)
		}))
		if got := queryScamalyticsScore(context.Background(), &http.Client{Transport: tr}, "198.51.100.103"); got != -1 {
			t.Fatalf("expected -1 for out-of-range score, got %d", got)
		}
	})
}

func TestRiskBadgeCorroborationAndAbuseSemantics(t *testing.T) {
	cases := []struct {
		name      string
		prof      IPProfile
		wantBadge string
		wantEvSub string
	}{
		{
			name: "solo_ipapi_res_proxy_downgraded_to_suspected",
			prof: IPProfile{
				IP: "73.15.1.10", LandingCountry: "US", WHOISCountry: "US", ASN: 7922,
				ASOrg: "Comcast Cable", HasIPPure: true, HasIPAPI: true, HasIPAPIRisk: true, HasWHOIS: true,
				RawRes: true, RawProxy: true, FraudScore: -1,
			},
			wantBadge: "疑似代理",
			wantEvSub: "sources=1, flagged=1",
		},
		{
			name: "solo_ipapi_hosting_proxy_with_clean_scores_downgraded",
			prof: IPProfile{
				IP: "45.32.10.20", LandingCountry: "JP", WHOISCountry: "JP", ASN: 20473,
				ASOrg: "Vultr", HasIPPure: true, HasIPAPI: true, HasIPAPIRisk: true, HasWHOIS: true,
				RawHosting: true, RawProxy: true, FraudScore: 5, HasScamalytics: true, ScamalyticsScore: 0,
			},
			wantBadge: "疑似代理",
			wantEvSub: "sources=3, flagged=1",
		},
		{
			name: "solo_ippure_92_labeled_high_fraud_score",
			prof: IPProfile{
				IP: "203.0.113.50", LandingCountry: "US", WHOISCountry: "US",
				HasIPPure: true, HasIPAPI: true, HasWHOIS: true, RawHosting: true, FraudScore: 92,
			},
			wantBadge: "高欺诈分",
			wantEvSub: "ippure(fraud=92)",
		},
		{
			name: "corroborated_ippure_92_plus_sfs_labeled_high_abuse",
			prof: IPProfile{
				IP: "203.0.113.51", LandingCountry: "US", WHOISCountry: "US",
				HasIPPure: true, HasIPAPI: true, HasWHOIS: true, RawHosting: true, FraudScore: 92,
				HasStopForumSpam: true, SFSAppears: true, SFSFrequency: 5,
			},
			wantBadge: "高危滥用",
			wantEvSub: "stopforumspam(appears=true,freq=5)",
		},
		{
			name: "solo_scamalytics_90_labeled_proxy_and_high_abuse",
			prof: IPProfile{
				IP: "203.0.113.52", LandingCountry: "US", WHOISCountry: "US",
				HasWHOIS: true, HasIPAPI: true, RawHosting: true, FraudScore: -1,
				HasScamalytics: true, ScamalyticsScore: 90,
			},
			wantBadge: "代理/高危滥用",
			wantEvSub: "scamalytics(fraud=90)",
		},
		{
			name: "sfs_moderate_reports_labeled_abuse_report",
			prof: IPProfile{
				IP: "203.0.113.53", LandingCountry: "DE", WHOISCountry: "DE",
				HasWHOIS: true, HasIPAPI: true, RawHosting: true, FraudScore: 10,
				HasStopForumSpam: true, SFSAppears: true, SFSFrequency: 8,
			},
			wantBadge: "滥用举报",
			wantEvSub: "sources=2, flagged=1",
		},
		{
			name: "tor_185_220_101_0_full_multi_source",
			prof: IPProfile{
				IP: "185.220.101.0", LandingCountry: "DE", WHOISCountry: "DE", ASN: 60729,
				ASOrg: "Artikel10 e.V.", OrgName: "Artikel10 e.V.",
				HasWHOIS: true, HasIPPure: true, FraudScore: 92,
				HasScamalytics: true, ScamalyticsScore: 0,
				HasIPAPI: true, HasIPAPIRisk: true, RawHosting: true, RawProxy: true,
				HasStopForumSpam: true, SFSAppears: true, SFSFrequency: 94, SFSTorExit: true,
				HasTorList: true, InTorList: true,
			},
			wantBadge: "Tor/高危滥用",
			wantEvSub: "sources=5, flagged=4",
		},
		{
			name: "torlist_only_miss_stays_dash",
			prof: IPProfile{
				IP: "198.51.100.200", LandingCountry: "US", WHOISCountry: "US",
				HasWHOIS: true, FraudScore: -1, HasTorList: true, InTorList: false,
			},
			wantBadge: "-",
			wantEvSub: "torlist(hit=false)",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := tc.prof
			EvaluateCleanIPModel(&p)
			res := detectIPBadges(context.Background(), &SharedEnv{ipProfileData: &p})
			if res.RawValue != tc.wantBadge {
				t.Fatalf("badge = %q, want %q (evidence=%q, reason=%q)", res.RawValue, tc.wantBadge, res.Evidence, res.Reason)
			}
			if !strings.Contains(res.Evidence, tc.wantEvSub) {
				t.Fatalf("evidence %q missing %q", res.Evidence, tc.wantEvSub)
			}
			if tc.wantBadge == "-" && res.Reason != "risk_source_missing" {
				t.Fatalf("expected risk_source_missing, got %+v", res)
			}
		})
	}
}

func TestThirdPartySubnetOrgDistinguishesNonProfit(t *testing.T) {
	cases := []struct {
		name string
		prof IPProfile
		want string
	}{
		{
			name: "commercial_third_party_chiron",
			prof: IPProfile{ASN: 22773, ASOrg: "Cox Communications Inc.", ISPName: "Cox Communications Inc.", OrgName: "Chiron Software LLC"},
			want: "代理商网段",
		},
		{
			name: "german_nonprofit_ev",
			prof: IPProfile{ASN: 3320, ASOrg: "Deutsche Telekom AG", ISPName: "Deutsche Telekom AG", OrgName: "Artikel10 e.V."},
			want: "非ISP子段",
		},
		{
			name: "foundation_and_institute",
			prof: IPProfile{ASN: 3320, ASOrg: "Deutsche Telekom AG", ISPName: "Deutsche Telekom AG", OrgName: "Fraunhofer Institute"},
			want: "非ISP子段",
		},
		{
			name: "nonprofit_with_explicit_proxy_keyword_still_reseller",
			prof: IPProfile{ASN: 3320, ASOrg: "Deutsche Telekom AG", ISPName: "Deutsche Telekom AG", OrgName: "Example e.V. Proxy Services"},
			want: "代理商网段",
		},
		{
			name: "ev_does_not_match_dev_substring",
			prof: IPProfile{ASN: 22773, ASOrg: "Cox Communications Inc.", ISPName: "Cox Communications Inc.", OrgName: "Clever Dev. Studio LLC"},
			want: "代理商网段",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := detectThirdPartySubnetOrg(&tc.prof); got != tc.want {
				t.Fatalf("detectThirdPartySubnetOrg() = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestStopForumSpamAndTorExitListFetching(t *testing.T) {
	t.Run("stopforumspam_valid_and_invalid_payloads", func(t *testing.T) {
		tr := newRoutedTLSTransport(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Query().Get("ip") {
			case "185.220.101.0":
				_, _ = io.WriteString(w, `{"success":1,"ip":{"value":"185.220.101.0","appears":1,"frequency":94,"torexit":1}}`)
			case "1.1.1.1":
				_, _ = io.WriteString(w, `{"success":1,"ip":{"value":"1.1.1.1","appears":0,"frequency":0}}`)
			case "198.51.100.1":
				_, _ = io.WriteString(w, `{"success":1,"ip":{"value":"198.51.100.1","appears":1}}`) // 缺 frequency
			case "198.51.100.2":
				_, _ = io.WriteString(w, `{"success":1,"ip":{"value":"203.0.113.9","appears":0,"frequency":0}}`) // IP 不匹配
			default:
				w.WriteHeader(http.StatusServiceUnavailable)
			}
		}))
		cli := &http.Client{Transport: tr}

		tor := queryStopForumSpam(context.Background(), cli, "185.220.101.0")
		if !tor.ok || !tor.appears || tor.frequency != 94 || !tor.torExit {
			t.Fatalf("unexpected tor sfs result: %+v", tor)
		}
		clean := queryStopForumSpam(context.Background(), cli, "1.1.1.1")
		if !clean.ok || clean.appears || clean.frequency != 0 || clean.torExit {
			t.Fatalf("unexpected clean sfs result: %+v", clean)
		}
		if bad := queryStopForumSpam(context.Background(), cli, "198.51.100.1"); bad.ok {
			t.Fatalf("missing frequency must fail: %+v", bad)
		}
		if bad := queryStopForumSpam(context.Background(), cli, "198.51.100.2"); bad.ok {
			t.Fatalf("mismatched ip must fail: %+v", bad)
		}
	})

	t.Run("tor_exit_list_ipv4_cached_and_ipv6_uncovered", func(t *testing.T) {
		resetTorExitListCache()
		t.Cleanup(resetTorExitListCache)
		var hits atomic.Int32
		var lines []string
		lines = append(lines, "# Tor exit list comment")
		for i := 1; i <= 12; i++ {
			lines = append(lines, fmt.Sprintf("185.220.101.%d", i))
		}
		body := strings.Join(lines, "\n") + "\n"
		tr := newRoutedTLSTransport(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			_, _ = io.WriteString(w, body)
		}))
		cli := &http.Client{Transport: tr}

		if loaded, hit := queryTorExitListCached(context.Background(), context.Background(), cli, "2001:db8::1"); loaded || hit {
			t.Fatalf("IPv6 must stay uncovered, got loaded=%v hit=%v", loaded, hit)
		}
		if hits.Load() != 0 {
			t.Fatalf("IPv6 must not trigger tor bulk list download, hits=%d", hits.Load())
		}
		if loaded, hit := queryTorExitListCached(context.Background(), context.Background(), cli, "185.220.101.5"); !loaded || !hit {
			t.Fatalf("expected listed IPv4 hit, got loaded=%v hit=%v", loaded, hit)
		}
		if loaded, hit := queryTorExitListCached(context.Background(), context.Background(), cli, "198.51.100.55"); !loaded || hit {
			t.Fatalf("expected unlisted IPv4 miss, got loaded=%v hit=%v", loaded, hit)
		}
		if got := hits.Load(); got != 1 {
			t.Fatalf("expected single cached fetch, got %d hits", got)
		}
	})

	t.Run("tor_exit_list_rejects_short_or_html_response", func(t *testing.T) {
		resetTorExitListCache()
		t.Cleanup(resetTorExitListCache)
		var hits atomic.Int32
		tr := newRoutedTLSTransport(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			_, _ = io.WriteString(w, "<html>captive portal</html>")
		}))
		cli := &http.Client{Transport: tr}
		if loaded, hit := queryTorExitListCached(context.Background(), context.Background(), cli, "185.220.101.5"); loaded || hit {
			t.Fatalf("captive portal HTML must be rejected, got loaded=%v hit=%v", loaded, hit)
		}
		// 失败冷却期避免重复请求
		if loaded, hit := queryTorExitListCached(context.Background(), context.Background(), cli, "185.220.101.6"); loaded || hit {
			t.Fatalf("cooldown must keep loaded=false, got loaded=%v hit=%v", loaded, hit)
		}
		if hits.Load() != 1 {
			t.Fatalf("expected failure cooldown to keep hits=1, got %d", hits.Load())
		}
	})

	t.Run("unknown_initial_ip_runs_followup_sources_when_agreed", func(t *testing.T) {
		resetTorExitListCache()
		t.Cleanup(resetTorExitListCache)
		const ip = "185.220.101.4"
		var lines []string
		for i := 1; i <= 12; i++ {
			lines = append(lines, fmt.Sprintf("185.220.101.%d", i))
		}
		tr := newRoutedTLSTransport(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.Host {
			case "my.ippure.com":
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"ip":"`+ip+`","countryCode":"DE","fraudScore":92,"isResidential":false}`)
			case "scamalytics.com":
				_, _ = io.WriteString(w, `{"score":"0"}`)
			case "api.stopforumspam.org":
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"success":1,"ip":{"value":"`+ip+`","appears":1,"frequency":55,"torexit":1}}`)
			case "check.torproject.org":
				_, _ = io.WriteString(w, strings.Join(lines, "\n")+"\n")
			case "stat.ripe.net":
				w.Header().Set("Content-Type", "application/json")
				_, _ = io.WriteString(w, `{"data":{"records":[[{"key":"country","value":"DE"}]]}}`)
			default:
				w.WriteHeader(http.StatusServiceUnavailable)
			}
		}))
		env := &SharedEnv{BaseTransport: tr, IPApiURL: "off", IPHTTPSURL: "off"}
		p := env.buildIPProfile(context.Background())
		if !p.HasScamalytics || !p.HasStopForumSpam || !p.HasTorList || !p.InTorList || p.FraudScore != 92 || p.ScamalyticsScore != 0 {
			t.Fatalf("expected all followup sources populated, got %+v", p)
		}
		res := detectIPBadges(context.Background(), &SharedEnv{ipProfileData: p})
		if res.RawValue != "Tor/高危滥用" {
			t.Fatalf("unexpected badges: %+v", res)
		}
	})

	t.Run("infra_cdn_sfs_hit_reports_infra_exempt", func(t *testing.T) {
		p := &IPProfile{
			IP: "104.28.0.99", ASN: 13335, ASOrg: "Cloudflare Inc",
			HasStopForumSpam: true, SFSAppears: true, SFSFrequency: 12,
		}
		EvaluateCleanIPModel(p)
		res := detectIPBadges(context.Background(), &SharedEnv{ipProfileData: p})
		if res.RawValue != "无" || res.Reason != "infra_exempt" || !strings.Contains(res.Evidence, "stopforumspam(appears=true,freq=12)") {
			t.Fatalf("expected infra_exempt with sfs evidence, got %+v", res)
		}
	})
}
