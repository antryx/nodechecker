package unlock

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/antryx/nodechecker/internal/config"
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
		res := detectIPAnon(context.Background(), &SharedEnv{ipProfileData: p})
		if res.RawValue != "未核全" || res.Reason != "risk_partial" {
			t.Fatalf("expected 未核全 / risk_partial, got %+v", res)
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
		res := detectIPAbuse(context.Background(), &SharedEnv{ipProfileData: p})
		if res.RawValue != "单源高分" {
			t.Fatalf("solo IPPure 92 contradicted by Scamalytics 0 should be 单源高分, got %+v", res)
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

	t.Run("ippure_out_of_range_ignored_at_collection_and_in_diagnostics", func(t *testing.T) {
		const ip = "198.51.100.104"
		ipProfileCache.Delete(ip + "|US")
		resetTorExitListCache()
		t.Cleanup(func() {
			ipProfileCache.Delete(ip + "|US")
			resetTorExitListCache()
		})
		tr := newRoutedTLSTransport(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.Host {
			case "my.ippure.com":
				_, _ = io.WriteString(w, `{"ip":"`+ip+`","countryCode":"US","fraudScore":101,"isResidential":false}`)
			case "stat.ripe.net":
				_, _ = io.WriteString(w, `{"data":{"records":[[{"key":"inetnum","value":"192.0.2.0/24"},{"key":"country","value":"US"}]]}}`)
			default:
				w.WriteHeader(http.StatusServiceUnavailable)
			}
		}))
		env := &SharedEnv{BaseTransport: tr, LandingIP: ip, LandingCountry: "US", IPApiURL: "off", IPHTTPSURL: "off"}
		p := env.buildIPProfile(context.Background())
		if p.FraudScore != -1 {
			t.Fatalf("out-of-range IPPure score was retained: %+v", p)
		}
		res := detectIPAbuse(context.Background(), &SharedEnv{ipProfileData: p})
		if strings.Contains(res.Evidence, "ippure(") {
			t.Fatalf("out-of-range IPPure score reached diagnostics: %+v", res)
		}

		manual := &IPProfile{IP: ip, Attribution: AttrNative, FraudScore: 101}
		res = detectIPAbuse(context.Background(), &SharedEnv{ipProfileData: manual})
		if strings.Contains(res.Evidence, "ippure(") {
			t.Fatalf("diagnostics accepted an invalid manually constructed score: %+v", res)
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
			name: "solo_ippure_92_labeled_single_source_high_score",
			prof: IPProfile{
				IP: "203.0.113.50", LandingCountry: "US", WHOISCountry: "US",
				HasIPPure: true, HasIPAPI: true, HasWHOIS: true, RawHosting: true, FraudScore: 92,
			},
			wantBadge: "单源高分",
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
			name: "solo_scamalytics_90_no_proxy_labeled_single_source_high_score",
			prof: IPProfile{
				IP: "203.0.113.52", LandingCountry: "US", WHOISCountry: "US",
				HasWHOIS: true, HasIPAPI: true, RawHosting: true, FraudScore: -1,
				HasScamalytics: true, ScamalyticsScore: 90,
			},
			wantBadge: "单源高分",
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
			wantBadge: "未核全",
			wantEvSub: "torlist(hit=false)",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := tc.prof
			EvaluateCleanIPModel(&p)
			var gotVal, gotReason, gotEv string
			switch tc.wantBadge {
			case "Tor/高危滥用":
				anon := detectIPAnon(context.Background(), &SharedEnv{ipProfileData: &p})
				abuse := detectIPAbuse(context.Background(), &SharedEnv{ipProfileData: &p})
				gotVal, gotReason, gotEv = anon.RawValue+"/"+abuse.RawValue, anon.Reason, abuse.Evidence
			case "疑似代理", "未核全":
				res := detectIPAnon(context.Background(), &SharedEnv{ipProfileData: &p})
				gotVal, gotReason, gotEv = res.RawValue, res.Reason, res.Evidence
			default:
				res := detectIPAbuse(context.Background(), &SharedEnv{ipProfileData: &p})
				gotVal, gotReason, gotEv = res.RawValue, res.Reason, res.Evidence
			}
			if gotVal != tc.wantBadge {
				t.Fatalf("orthogonal label = %q, want %q (evidence=%q, reason=%q)", gotVal, tc.wantBadge, gotEv, gotReason)
			}
			if !strings.Contains(gotEv, tc.wantEvSub) {
				t.Fatalf("evidence %q missing %q", gotEv, tc.wantEvSub)
			}
			if tc.wantBadge == "未核全" && gotReason != "risk_source_missing" {
				t.Fatalf("expected risk_source_missing, got %q (%q)", gotReason, gotEv)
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
		anon := detectIPAnon(context.Background(), &SharedEnv{ipProfileData: p})
		abuse := detectIPAbuse(context.Background(), &SharedEnv{ipProfileData: p})
		if anon.RawValue != "Tor" || abuse.RawValue != "高危滥用" {
			t.Fatalf("unexpected orthogonal risk labels: anon=%+v abuse=%+v", anon, abuse)
		}
	})

	t.Run("infra_cdn_sfs_hit_reports_infra_exempt", func(t *testing.T) {
		p := &IPProfile{
			IP: "104.28.0.99", ASN: 13335, ASOrg: "Cloudflare Inc",
			HasStopForumSpam: true, SFSAppears: true, SFSFrequency: 12,
		}
		EvaluateCleanIPModel(p)
		res := detectIPAbuse(context.Background(), &SharedEnv{ipProfileData: p})
		if res.RawValue != "无" || res.Reason != "infra_exempt" || !strings.Contains(res.Evidence, "stopforumspam(appears=true,freq=12)") {
			t.Fatalf("expected infra_exempt with sfs evidence, got %+v", res)
		}
	})
}

func TestOrthogonalIPColumnsAndDiagnosticScores(t *testing.T) {
	cases := []struct {
		name     string
		prof     IPProfile
		wantAttr string
		wantType string
		wantSub  string
		wantAnon string
		wantAbu  string
		wantCov  string
		wantPure string
		wantScam string
		wantASN  string
	}{
		{
			name: "clean_ipv4_full_5_of_5",
			prof: IPProfile{
				IP: "111.252.182.128", LandingCountry: "TW", WHOISCountry: "TW",
				ASN: 3462, ASOrg: "Chunghwa Telecom", ISPName: "Chunghwa Telecom", OrgName: "Chunghwa Telecom",
				HasIPPure: true, FraudScore: 0,
				HasScamalytics: true, ScamalyticsScore: 0,
				HasIPAPI: true, HasIPAPIRisk: true, RawRes: true,
				HasStopForumSpam: true, SFSAppears: false, SFSFrequency: 0,
				HasTorList: true, InTorList: false,
			},
			wantAttr: "原生", wantType: "住宅", wantSub: "正常",
			wantAnon: "无", wantAbu: "无", wantCov: "5/5源",
			wantPure: "0", wantScam: "0", wantASN: "AS3462 Chunghwa Telecom",
		},
		{
			name: "datacamp_limited_classified_as_hosting_not_unknown_or_reseller",
			prof: IPProfile{
				IP: "185.100.1.2", LandingCountry: "JP", WHOISCountry: "CZ",
				ASN: 212238, ASOrg: "Datacamp Limited", ISPName: "Datacamp Limited", OrgName: "Datacamp Limited",
				HasIPInfo: true, FraudScore: -1,
			},
			wantAttr: "广播", wantType: "机房", wantSub: "正常",
			wantAnon: "未核全", wantAbu: "未核全", wantCov: "0/5源",
			wantPure: "", wantScam: "", wantASN: "AS212238 Datacamp Limited",
		},
		{
			name: "bogon_in_core_attribution_not_abuse",
			prof: IPProfile{
				IP: "10.0.0.5", LandingCountry: "US", WHOISCountry: "US", FraudScore: -1,
			},
			wantAttr: "Bogon", wantType: "未知", wantSub: "未知",
			wantAnon: "未核全", wantAbu: "未核全", wantCov: "0/5源",
		},
		{
			name: "cdn_warp_sets_na_and_privacy_relay",
			prof: IPProfile{
				IP: "104.28.15.2", LandingCountry: "SG", WHOISCountry: "US",
				ASN: 13335, ASOrg: "Cloudflare, Inc.", OrgName: "Cloudflare WARP", FraudScore: -1,
			},
			wantAttr: "不适用", wantType: "CDN", wantSub: "正常",
			wantAnon: "隐私中继", wantAbu: "无", wantCov: "0/5源",
			wantASN: "AS13335 Cloudflare, Inc.",
		},
		{
			name: "public_dns_sets_na_and_exempt",
			prof: IPProfile{
				IP: "8.8.8.8", LandingCountry: "JP", WHOISCountry: "US",
				ASN: 15169, ASOrg: "Google LLC", FraudScore: -1,
			},
			wantAttr: "不适用", wantType: "公共DNS", wantSub: "正常",
			wantAnon: "无", wantAbu: "无", wantCov: "0/5源",
			wantASN: "AS15169 Google LLC",
		},
		{
			name: "ipv4_torlist_miss_plus_one_general_stays_partial",
			prof: IPProfile{
				IP: "198.51.100.10", LandingCountry: "US", WHOISCountry: "US",
				HasIPAPI: true, RawHosting: true, FraudScore: -1,
				HasScamalytics: true, ScamalyticsScore: 0,
				HasTorList: true, InTorList: false,
			},
			wantAttr: "原生", wantType: "机房", wantSub: "正常",
			wantAnon: "未核全", wantAbu: "未核全", wantCov: "2/5源",
			wantPure: "", wantScam: "0",
		},
		{
			name: "ipv6_dynamic_denominator_3_two_general_clears",
			prof: IPProfile{
				IP: "2001:db8::1", LandingCountry: "DE", WHOISCountry: "DE",
				HasIPAPI: true, RawHosting: true, FraudScore: -1,
				HasScamalytics: true, ScamalyticsScore: 0,
				HasStopForumSpam: true, SFSAppears: false, SFSFrequency: 0,
			},
			wantAttr: "原生", wantType: "机房", wantSub: "正常",
			wantAnon: "无", wantAbu: "无", wantCov: "2/3源",
			wantPure: "", wantScam: "0",
		},
		{
			name: "ipv6_single_general_stays_partial",
			prof: IPProfile{
				IP: "2001:db8::2", LandingCountry: "DE", WHOISCountry: "DE",
				HasIPAPI: true, RawHosting: true, FraudScore: -1,
				HasScamalytics: true, ScamalyticsScore: 0,
			},
			wantAttr: "原生", wantType: "机房", wantSub: "正常",
			wantAnon: "未核全", wantAbu: "未核全", wantCov: "1/3源",
			wantPure: "", wantScam: "0",
		},
		{
			name: "solo_scamalytics_90_only_single_source_high_score",
			prof: IPProfile{
				IP: "203.0.113.52", LandingCountry: "US", WHOISCountry: "US",
				HasIPAPI: true, RawHosting: true, FraudScore: -1,
				HasScamalytics: true, ScamalyticsScore: 90,
			},
			wantAttr: "原生", wantType: "机房", wantSub: "正常",
			wantAnon: "未核全", wantAbu: "单源高分", wantCov: "1/5源",
			wantPure: "", wantScam: "90",
		},
		{
			name: "corroborated_scores_do_not_pollute_anonymity",
			prof: IPProfile{
				IP: "203.0.113.55", LandingCountry: "US", WHOISCountry: "US",
				HasIPPure: true, FraudScore: 80,
				HasScamalytics: true, ScamalyticsScore: 55,
				HasIPAPI: true, RawHosting: true,
			},
			wantAttr: "原生", wantType: "机房", wantSub: "正常",
			wantAnon: "无", wantAbu: "高危滥用", wantCov: "2/5源",
			wantPure: "80", wantScam: "55",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := tc.prof
			EvaluateCleanIPModel(&p)
			env := &SharedEnv{ipProfileData: &p}
			ctx := context.Background()
			check := func(col string, fn func(context.Context, *SharedEnv) Result, want string) {
				got := fn(ctx, env).FormatCellWithRegion(false)
				if got != want {
					t.Errorf("%s = %q, want %q", col, got, want)
				}
			}
			check("核心归属", detectIPNative, tc.wantAttr)
			check("接入用途", detectIPUsage, tc.wantType)
			check("网段特征", detectIPSubnet, tc.wantSub)
			check("匿名属性", detectIPAnon, tc.wantAnon)
			check("滥用信号", detectIPAbuse, tc.wantAbu)
			check("核验覆盖", detectIPCoverage, tc.wantCov)
			for _, score := range []struct{ source, want string }{{"ippure", tc.wantPure}, {"scamalytics", tc.wantScam}} {
				for _, result := range []Result{detectIPAnon(ctx, env), detectIPAbuse(ctx, env)} {
					marker := score.source + "(fraud="
					if score.want == "" {
						if strings.Contains(result.Evidence, marker) {
							t.Errorf("unexpected %s score in evidence: %q", score.source, result.Evidence)
						}
					} else if !strings.Contains(result.Evidence, marker+score.want+")") {
						t.Errorf("missing %s score %s in evidence: %q", score.source, score.want, result.Evidence)
					}
				}
			}
			check("ASN/机构", detectIPASN, tc.wantASN)
		})
	}
}

func TestParameterizedIPLookupURLsAndPrefixOverviewFallback(t *testing.T) {
	t.Run("resolve_ipapi_and_ipinfo_urls", func(t *testing.T) {
		apiDefault := "http://ip-api.com/json/?fields=status,countryCode,as,query"
		if got := resolveIPAPIURL(apiDefault, "107.149.35.142"); got != "http://ip-api.com/json/107.149.35.142?fields=status,countryCode,as,query" {
			t.Fatalf("unexpected ip-api v4 rewrite: %q", got)
		}
		if got := resolveIPAPIURL(apiDefault, "::ffff:198.1.233.186"); got != "http://ip-api.com/json/198.1.233.186?fields=status,countryCode,as,query" {
			t.Fatalf("unexpected ip-api mapped v4 rewrite: %q", got)
		}
		if got := resolveIPAPIURL("https://example.com/json/?fields=query", "1.2.3.4"); got != "https://example.com/json/?fields=query" {
			t.Fatalf("custom host must not be rewritten: %q", got)
		}
		if got := resolveIPAPIURL("https://example.com/api/{ip}", "2606:4700:7::"); got != "https://example.com/api/2606:4700:7::" {
			t.Fatalf("placeholder rewrite failed: %q", got)
		}
		if got := resolveIPAPIURL("https://example.com/api/{ip}", ""); got != "" {
			t.Fatalf("template missing ip must skip ipapi: %q", got)
		}
		if got := resolveIPInfoURL("https://ipinfo.io/json", "107.149.35.142"); got != "https://ipinfo.io/107.149.35.142/json" {
			t.Fatalf("unexpected ipinfo v4 rewrite: %q", got)
		}
		if got := resolveIPInfoURL("https://ipinfo.io/json", "2606:4700:7::"); got != "https://ipinfo.io/2606:4700:7::/json" {
			t.Fatalf("unexpected ipinfo v6 rewrite: %q", got)
		}
		if got := resolveIPInfoURL("https://ipinfo.io/json", ""); got != "https://ipinfo.io/json" {
			t.Fatalf("empty ip must preserve default self-check url: %q", got)
		}
		if got := resolveIPInfoURL("https://example.com/{ip}/json", ""); got != "" {
			t.Fatalf("template missing ip must skip: %q", got)
		}
		if got := resolveIPInfoURL("https://ipinfo.test/json", "1.2.3.4"); got != "https://ipinfo.test/json" {
			t.Fatalf("custom ipinfo host must not be rewritten: %q", got)
		}
	})

	t.Run("ipapi_template_without_target_is_not_requested", func(t *testing.T) {
		var templateHits atomic.Int32
		tr := newRoutedTLSTransport(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Host == "example.com" {
				templateHits.Add(1)
			}
			w.WriteHeader(http.StatusServiceUnavailable)
		}))
		env := &SharedEnv{BaseTransport: tr, IPApiURL: "https://example.com/api/{ip}", IPHTTPSURL: "off"}
		_ = env.buildIPProfile(context.Background())
		if got := templateHits.Load(); got != 0 {
			t.Fatalf("unresolved {ip} template reached the network %d times", got)
		}
	})

	t.Run("prefix_overview_only_called_when_asn_missing", func(t *testing.T) {
		const targetMissing = "198.51.100.210"
		const targetPresent = "198.51.100.211"
		ripePrefixCache.Delete(targetMissing)
		ripePrefixCache.Delete(targetPresent)
		t.Cleanup(func() {
			ripePrefixCache.Delete(targetMissing)
			ripePrefixCache.Delete(targetPresent)
		})
		var poHits atomic.Int32
		tr := newRoutedTLSTransport(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch {
			case r.Host == "stat.ripe.net" && strings.Contains(r.URL.Path, "prefix-overview"):
				poHits.Add(1)
				_, _ = io.WriteString(w, `{"data":{"asns":[{"asn":212238,"holder":"CDNEXT Datacamp Limited"}]}}`)
			case r.Host == "stat.ripe.net" && strings.Contains(r.URL.Path, "whois"):
				_, _ = io.WriteString(w, `{"data":{"records":[[{"key":"country","value":"DE"}]]}}`)
			case r.Host == "ipapi.test" && strings.Contains(r.URL.RawQuery, "present"):
				_, _ = io.WriteString(w, `{"status":"success","query":"`+targetPresent+`","countryCode":"DE","as":"AS24940 Hetzner Online GmbH","hosting":true}`)
			default:
				w.WriteHeader(http.StatusServiceUnavailable)
			}
		}))

		// When ASN is already populated, prefix-overview must not fire.
		envOK := &SharedEnv{BaseTransport: tr, LandingIP: targetPresent, LandingCountry: "DE", IPApiURL: "https://ipapi.test/json?case=present", IPHTTPSURL: "off"}
		pOK := envOK.buildIPProfile(context.Background())
		if pOK.ASN != 24940 || pOK.HasPrefixOverview || poHits.Load() != 0 {
			t.Fatalf("expected prefix-overview skipped when ASN present, got p=%+v hits=%d", pOK, poHits.Load())
		}

		// When ASN is missing, prefix-overview fills ASN/holder and enables hosting classification without faking business.
		envMiss := &SharedEnv{BaseTransport: tr, LandingIP: targetMissing, LandingCountry: "DE", IPApiURL: "off", IPHTTPSURL: "off"}
		pMiss := envMiss.buildIPProfile(context.Background())
		if !pMiss.HasPrefixOverview || pMiss.ASN != 212238 || pMiss.PrimaryType != TypeHosting || poHits.Load() != 1 {
			t.Fatalf("expected prefix-overview fallback to populate AS212238 机房, got p=%+v hits=%d", pMiss, poHits.Load())
		}
		if got := detectIPASN(context.Background(), &SharedEnv{ipProfileData: pMiss}); got.RawValue != "AS212238 CDNEXT Datacamp Limited" || got.Evidence != "ripestat_prefix_overview" {
			t.Fatalf("ASN/机构 = %+v, want AS212238 CDNEXT Datacamp Limited with ripestat_prefix_overview evidence", got)
		}
	})

	t.Run("parameterized_ipapi_and_ipinfo_survive_ippure_pool_mismatch", func(t *testing.T) {
		const target = "203.0.113.142"
		const poolPeer = "203.0.113.139"
		var mu sync.Mutex
		var sawAPIPath, sawInfoPath string
		tr := newRoutedTLSTransport(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.Host {
			case "my.ippure.com":
				// Self-check exits from SNAT pool peer — must still be rejected cleanly (strict match preserved).
				_, _ = io.WriteString(w, `{"ip":"`+poolPeer+`","countryCode":"FI","fraudScore":90,"isResidential":false}`)
			case "ip-api.com":
				mu.Lock()
				sawAPIPath = r.URL.Path
				mu.Unlock()
				_, _ = io.WriteString(w, `{"status":"success","query":"`+target+`","countryCode":"FI","as":"AS212238 Datacamp Limited","proxy":true,"hosting":false}`)
			case "ipinfo.io":
				mu.Lock()
				sawInfoPath = r.URL.Path
				mu.Unlock()
				_, _ = io.WriteString(w, `{"ip":"`+target+`","country":"FI","org":"AS212238 Datacamp Limited"}`)
			case "stat.ripe.net":
				_, _ = io.WriteString(w, `{"data":{"records":[[{"key":"inetnum","value":"203.0.113.0 - 203.0.113.255"},{"key":"country","value":"FI"}]]}}`)
			default:
				w.WriteHeader(http.StatusServiceUnavailable)
			}
		}))
		// Use https:// because newRoutedTLSTransport wraps httptest.NewTLSServer; rewrite logic is scheme-agnostic.
		env := &SharedEnv{
			BaseTransport:  tr,
			LandingIP:      target,
			LandingCountry: "FI",
			IPApiURL:       strings.Replace(config.DefaultIPAPIURL, "http://", "https://", 1),
			IPHTTPSURL:     config.DefaultIPHTTPSURL,
		}
		p := env.buildIPProfile(context.Background())
		mu.Lock()
		gotAPI, gotInfo := sawAPIPath, sawInfoPath
		mu.Unlock()
		if gotAPI != "/json/"+target || gotInfo != "/"+target+"/json" {
			t.Fatalf("expected parameterized paths, got api=%q info=%q", gotAPI, gotInfo)
		}
		if p.HasIPPure || !p.HasIPAPI || !p.HasIPInfo {
			t.Fatalf("expected strict ippure rejection with exact ip-api & ipinfo accepted, got %+v", p)
		}
		if p.ASN != 212238 || p.PrimaryType != TypeHosting || p.Attribution != AttrNative {
			t.Fatalf("expected 原生/机房/AS212238, got %+v", p)
		}
	})
}
