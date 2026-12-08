package unlock

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func ytSWPayload(cc1, cc2 string) string {
	q := func(s string) string {
		if s == "" {
			return "null"
		}
		return `"` + s + `"`
	}
	// [3] 为 Google 看到的客户端 IP，[43] 附近含 GFE/JA3 串：测试专门放入哨兵值，确保绝不外泄。
	return ")]}'\n\n" + fmt.Sprintf(`[["yt.sw.adr",null,[[["en",%s,%s,"203.0.113.77",null,null,1,null,[],null,null,"","",null,"UA",1,"2.20261201.01.00","Windows","10.0",null,null,null,"https://www.youtube.com/sw.js_data",null,null,null,null,null,null,null,null,null,null,null,null,null,null,null,null,null,null,null,null,null,1,"ja3=yt_sentinel_ja3_fingerprint,cc=%s,eid=yt_sentinel_eid",null]]]],[["yt.sw.other",1]]]`,
		q(cc1), q(cc2), strings.ToLower(strings.Trim(cc1+cc2, `"`)))
}

func ytPremHTML(title, extraHead, cfgJSON, visibleBody, dataJSON string) string {
	if dataJSON == "" {
		dataJSON = `{}`
	}
	return `<!doctype html><html><head><title>` + title + `</title>` + extraHead +
		`<script>ytcfg.set(` + cfgJSON + `);</script></head><body>` + visibleBody +
		`<h1>YouTube and YouTube Music ad-free</h1><p>Try it free</p>` +
		`<script>var ytInitialData = ` + dataJSON + `;</script></body></html>`
}

type ytRoute struct {
	status    int
	body      string
	redirect  string
	delay     time.Duration
	hijackCut bool
	header    http.Header
	onReq     func(*http.Request)
}

func newYouTubeTestEnv(t *testing.T, land string, routes map[string]ytRoute) (*SharedEnv, func()) {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rt, ok := routes[r.Host+" "+r.URL.Path]
		if !ok {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		if rt.onReq != nil {
			rt.onReq(r)
		}
		for k, vs := range rt.header {
			for _, v := range vs {
				w.Header().Add(k, v)
			}
		}
		if rt.delay > 0 {
			select {
			case <-time.After(rt.delay):
			case <-r.Context().Done():
				return
			}
		}
		if rt.redirect != "" {
			http.Redirect(w, r, rt.redirect, http.StatusFound)
			return
		}
		if rt.hijackCut {
			hj, ok := w.(http.Hijacker)
			if !ok {
				t.Error("hijack unsupported")
				return
			}
			conn, rw, err := hj.Hijack()
			if err != nil {
				return
			}
			defer conn.Close()
			body := rt.body
			_, _ = fmt.Fprintf(rw, "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body)+4096, body)
			_ = rw.Flush()
			return
		}
		st := rt.status
		if st == 0 {
			st = http.StatusOK
		}
		w.WriteHeader(st)
		_, _ = io.WriteString(w, rt.body)
	}))
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, srv.Listener.Addr().String())
		},
	}
	env := &SharedEnv{LandingCountry: land, BaseTransport: tr}
	return env, func() {
		tr.CloseIdleConnections()
		srv.Close()
	}
}

func ytBaseRoutes(premBody, swBody string) map[string]ytRoute {
	r := map[string]ytRoute{
		"www.youtube.com /premium": {body: premBody},
	}
	if swBody != "" {
		r["www.youtube.com /sw.js_data"] = ytRoute{body: swBody}
	} else {
		r["www.youtube.com /sw.js_data"] = ytRoute{status: http.StatusBadGateway}
	}
	return r
}

func TestYouTubeSWRegionParsingAndPrivacy(t *testing.T) {
	for _, tc := range []struct {
		name, body, wantCC, wantState string
	}{
		{"xssi pair", ytSWPayload("TW", "TW"), "TW", "ok"},
		{"first only", ytSWPayload("RU", ""), "RU", "ok"},
		{"second only", ytSWPayload("", "de"), "DE", "ok"},
		{"lowercase normalized", ytSWPayload("nl", "NL"), "NL", "ok"},
		{"pair conflict", ytSWPayload("US", "NL"), "", "ambig"},
		{"uk not iso2", ytSWPayload("UK", "UK"), "", "invalid"},
		{"pseudo code", ytSWPayload("XX", ""), "", "invalid"},
		{"datacenter label", ytSWPayload("US-EastRed", ""), "", "invalid"},
		{"wrong record tag", strings.Replace(ytSWPayload("US", "US"), "yt.sw.adr", "yt.sw.other", 1), "", "invalid"},
		{"shifted tuple", `[["yt.sw.adr",null,[[["en",["US"],"US"]]]]]`, "", "invalid"},
		{"html consent", `<html><body>Before you continue</body></html>`, "", "html"},
		{"oversize", strings.Repeat(" ", maxYouTubeSWBytes+1), "", "oversize"},
		{"empty", "", "", "empty"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cc, st := parseYouTubeSWRegion([]byte(tc.body))
			if cc != tc.wantCC || st != tc.wantState {
				t.Fatalf("got (%q,%q) want (%q,%q)", cc, st, tc.wantCC, tc.wantState)
			}
		})
	}

	routes := ytBaseRoutes(
		ytPremHTML("YouTube Premium", "", `{"INNERTUBE_CONTEXT_GL":"TW"}`, "", `{}`),
		ytSWPayload("TW", "TW"),
	)
	routes["www.youtube.com /premium"] = ytRoute{body: routes["www.youtube.com /premium"].body, delay: 20 * time.Millisecond}
	env, closeFn := newYouTubeTestEnv(t, "TW", routes)
	defer closeFn()
	got := detectYouTube(context.Background(), env)
	if got.Status != StatusUnlocked || got.Region != "TW" || got.RegionSource != "youtube_premium+sw" {
		t.Fatalf("unexpected result: %+v", got)
	}
	blob := got.Evidence
	if got.Err != nil {
		blob += got.Err.Error()
	}
	for _, secret := range []string{"203.0.113.77", "yt_sentinel_ja3_fingerprint", "yt_sentinel_eid"} {
		if strings.Contains(blob, secret) {
			t.Fatalf("sw.js_data sensitive field %q leaked into %q", secret, blob)
		}
	}
}

func TestYouTubeDecisionMatrix(t *testing.T) {
	premUS := ytPremHTML("YouTube Premium", `<link rel="canonical" href="https://www.youtube.com/premium">`, `{"INNERTUBE_CONTEXT_GL":"US"}`, "", `{}`)
	premCfgDE := ytPremHTML("YouTube Premium", "",
		`{"GL":"DE","INNERTUBE_CONTEXT_GL":"DE","INNERTUBE_CONTEXT_CLIENT_GL":"DE","INNERTUBE_CONTEXT":{"client":{"hl":"en","gl":"DE"}},"contentRegion":"US"}`, "", `{}`)
	premRUVisible := ytPremHTML("YouTube Premium", "", `{"INNERTUBE_CONTEXT_GL":"RU"}`,
		`<div>YouTube Premium <b>is not available</b> in your country</div>`, `{}`)
	premRUJSON := ytPremHTML("YouTube Premium", `<meta content="https://www.youtube.com/premium" property="og:url">`,
		`{"INNERTUBE_CONTEXT_GL":"RU"}`, "", `{"alertRenderer":{"text":{"simpleText":"YouTube Premium is not available in your area"}}}`)
	premFAQ := ytPremHTML("YouTube Premium", "", `{"INNERTUBE_CONTEXT_GL":"US"}`,
		`<a href="/help">Why is YouTube Premium not available in your country?</a>`, `{}`)
	premUnverTR := ytPremHTML("YouTube Premium", "", `{"INNERTUBE_CONTEXT_GL":"TR"}`,
		`<p>We couldn&#x27;t verify your country. Please see Help Center for more information.</p>`, `{}`)
	premOfferIN := ytPremHTML("YouTube Premium", "", `{"INNERTUBE_CONTEXT":{"client":{"hl":"en","gl":"\u0049\u004e"}}}`,
		`<p>This offer is not available</p>`, `{}`)
	premCN := ytPremHTML("YouTube Premium", "", `{"INNERTUBE_CONTEXT_GL":"CN"}`, "", `{}`)
	premCNGoogle := ytPremHTML("YouTube Premium", "", `{"INNERTUBE_CONTEXT_GL":"CN"}`, `<a href="https://www.google.cn/">Google</a>`, `{}`)
	premCNMarkerUS := ytPremHTML("YouTube Premium", "", `{"INNERTUBE_CONTEXT_GL":"US"}`, `<a href="https://www.google.cn/intl/zh-CN/">Google</a>`, `{}`)
	guideOnly := `<!doctype html><html><head><title>YouTube</title><script>ytcfg.set({"INNERTUBE_CONTEXT_GL":"US"});</script></head><body>` +
		`<script>var ytInitialData = {"guideSectionRenderer":{"items":[{"guideEntryRenderer":{"title":{"runs":[{"text":"YouTube Premium"}]},"navigationEndpoint":{"browseEndpoint":{"browseId":"SPunlimited"}},"formattedTitle":{"simpleText":"Ad-free YouTube Premium"}}}]}};</script>` +
		`</body></html>`
	scriptDecoy := ytPremHTML("YouTube Premium", "", `{"INNERTUBE_CONTEXT_GL":"US"}`, "",
		`{"helpArticle":{"text":"YouTube Premium is not available in your country"}}`)

	for _, tc := range []struct {
		name         string
		land         string
		prem         ytRoute
		sw           ytRoute
		policies     *ytRoute
		wantStatus   Status
		wantRegion   string
		wantNote     string
		wantReason   string
		wantSource   string
		wantCategory string
		wantCSV      string
	}{
		{
			name: "healthy with sw corroboration",
			land: "US", prem: ytRoute{delay: 20 * time.Millisecond, body: premUS}, sw: ytRoute{body: ytSWPayload("US", "US")},
			wantStatus: StatusUnlocked, wantRegion: "US", wantReason: "youtube_premium_ok", wantSource: "youtube_premium+sw", wantCSV: "√ US",
		},
		{
			name: "healthy without sw",
			land: "US", prem: ytRoute{body: premUS}, sw: ytRoute{status: 502},
			wantStatus: StatusUnlocked, wantRegion: "US", wantReason: "youtube_premium_ok", wantSource: "youtube_premium", wantCSV: "√ US",
		},
		{
			name: "ytcfg multi-field agreement ignores user contentRegion",
			land: "DE", prem: ytRoute{delay: 20 * time.Millisecond, body: premCfgDE}, sw: ytRoute{body: ytSWPayload("DE", "DE")},
			wantStatus: StatusUnlocked, wantRegion: "DE", wantReason: "youtube_premium_ok", wantSource: "youtube_premium+sw", wantCSV: "√ DE",
		},
		{
			name: "primary fields conflict",
			land: "US", prem: ytRoute{body: ytPremHTML("YouTube Premium", "", `{"GL":"US","INNERTUBE_CONTEXT_GL":"NL"}`, "", `{}`)}, sw: ytRoute{body: ytSWPayload("US", "US")},
			wantStatus: StatusError, wantReason: "region_ambiguous", wantCategory: "证据不足",
		},
		{
			name: "premium vs sw conflict",
			land: "US", prem: ytRoute{body: premUS}, sw: ytRoute{body: ytSWPayload("NL", "NL")},
			wantStatus: StatusError, wantReason: "region_conflict", wantCategory: "证据不足",
		},
		{
			name: "invalid primary UK",
			land: "GB", prem: ytRoute{body: ytPremHTML("YouTube Premium", "", `{"INNERTUBE_CONTEXT_GL":"UK"}`, "", `{}`)}, sw: ytRoute{status: 502},
			wantStatus: StatusError, wantReason: "invalid_region", wantCategory: "证据不足",
		},
		{
			name: "invalid primary numeric",
			land: "US", prem: ytRoute{body: ytPremHTML("YouTube Premium", "", `{"INNERTUBE_CONTEXT_GL":840}`, "", `{}`)}, sw: ytRoute{status: 502},
			wantStatus: StatusError, wantReason: "invalid_region", wantCategory: "证据不足",
		},
		{
			name: "guide sidebar decoy is not premium quote",
			land: "US", prem: ytRoute{body: guideOnly}, sw: ytRoute{body: ytSWPayload("US", "US")},
			wantStatus: StatusError, wantReason: "insufficient_evidence", wantCategory: "证据不足",
		},
		{
			name: "visible split no-premium banner RU",
			land: "RU", prem: ytRoute{delay: 20 * time.Millisecond, body: premRUVisible}, sw: ytRoute{body: ytSWPayload("RU", "RU")},
			wantStatus: StatusUnlocked, wantRegion: "RU", wantNote: "无会员", wantReason: "youtube_no_premium", wantSource: "youtube_premium+sw", wantCSV: "√(无会员) RU",
		},
		{
			name: "json alert no-premium area RU",
			land: "RU", prem: ytRoute{delay: 20 * time.Millisecond, body: premRUJSON}, sw: ytRoute{body: ytSWPayload("RU", "RU")},
			wantStatus: StatusUnlocked, wantRegion: "RU", wantNote: "无会员", wantReason: "youtube_no_premium", wantSource: "youtube_premium+sw", wantCSV: "√(无会员) RU",
		},
		{
			name: "faq question is not unavailability banner",
			land: "US", prem: ytRoute{body: premFAQ}, sw: ytRoute{body: ytSWPayload("US", "US")},
			wantStatus: StatusUnlocked, wantRegion: "US", wantReason: "youtube_premium_ok", wantCSV: "√ US",
		},
		{
			name: "script help text decoy does not demote to no-premium",
			land: "US", prem: ytRoute{body: scriptDecoy}, sw: ytRoute{body: ytSWPayload("US", "US")},
			wantStatus: StatusUnlocked, wantRegion: "US", wantReason: "youtube_premium_ok", wantCSV: "√ US",
		},
		{
			name: "country unverified corroborated",
			land: "TR", prem: ytRoute{body: premUnverTR}, sw: ytRoute{body: ytSWPayload("TR", "TR")},
			wantStatus: StatusUnlocked, wantRegion: "TR", wantNote: "会员未核实", wantReason: "youtube_premium_unverified", wantSource: "youtube_premium+sw", wantCSV: "√(会员未核实) TR",
		},
		{
			name: "country unverified uncorroborated",
			land: "US", prem: ytRoute{body: premUnverTR}, sw: ytRoute{status: 502},
			policies:   &ytRoute{body: "no country"},
			wantStatus: StatusError, wantReason: "country_unverified", wantCategory: "证据不足",
		},
		{
			name: "country unverified via policies",
			land: "TR", prem: ytRoute{body: premUnverTR}, sw: ytRoute{status: 502},
			policies:   &ytRoute{body: `[1,1,200,"TUR"]`},
			wantStatus: StatusUnlocked, wantRegion: "TR", wantNote: "会员未核实", wantReason: "youtube_premium_unverified", wantSource: "youtube_premium+gpol", wantCSV: "√(会员未核实) TR",
		},
		{
			name: "offer not available is unverified not geo block",
			land: "IN", prem: ytRoute{body: premOfferIN}, sw: ytRoute{body: ytSWPayload("IN", "IN")},
			wantStatus: StatusUnlocked, wantRegion: "IN", wantNote: "会员未核实", wantReason: "youtube_premium_unverified", wantSource: "youtube_premium+sw", wantCSV: "√(会员未核实) IN",
		},
		{
			name: "CN alone stays suspect",
			land: "US", prem: ytRoute{body: premCN}, sw: ytRoute{status: 502},
			policies:   &ytRoute{body: `[1,1,200,"USA"]`},
			wantStatus: StatusError, wantRegion: "CN", wantReason: "suspect_region", wantCategory: "证据不足",
		},
		{
			name: "CN corroborated by sw",
			land: "CN", prem: ytRoute{body: premCN}, sw: ytRoute{body: ytSWPayload("CN", "CN")},
			wantStatus: StatusLocked, wantRegion: "CN", wantReason: "region_blocked",
		},
		{
			name: "CN plus google.cn corroborated by policies",
			land: "US", prem: ytRoute{body: premCNGoogle}, sw: ytRoute{status: 502},
			policies:   &ytRoute{body: `[1,1,200,"CHN"]`},
			wantStatus: StatusLocked, wantRegion: "CN", wantReason: "region_blocked",
		},
		{
			name: "redirect google.cn corroborated by sw",
			land: "US", prem: ytRoute{redirect: "https://www.google.cn/"}, sw: ytRoute{body: ytSWPayload("CN", "CN")},
			wantStatus: StatusLocked, wantRegion: "CN", wantReason: "region_blocked",
		},
		{
			name: "redirect google.cn alone stays suspect",
			land: "US", prem: ytRoute{redirect: "https://www.google.cn/"}, sw: ytRoute{status: 502},
			policies:   &ytRoute{body: `[1,1,200,"USA"]`},
			wantStatus: StatusError, wantRegion: "CN", wantReason: "suspect_region", wantCategory: "证据不足",
		},
		{
			name: "google.cn marker conflicts with US primary",
			land: "US", prem: ytRoute{body: premCNMarkerUS}, sw: ytRoute{body: ytSWPayload("US", "US")},
			wantStatus: StatusError, wantReason: "region_conflict", wantCategory: "证据不足",
		},
		{
			name: "missing primary with sw only uncorroborated",
			land: "US", prem: ytRoute{body: ytPremHTML("YouTube Premium", "", `{"HL":"en"}`, "", `{}`)}, sw: ytRoute{body: ytSWPayload("JP", "JP")},
			policies:   &ytRoute{body: `no country`},
			wantStatus: StatusError, wantReason: "no_region", wantCategory: "证据不足",
		},
		{
			name: "non-CN primary against CN landing needs second source",
			land: "CN", prem: ytRoute{body: premUS}, sw: ytRoute{status: 502},
			policies:   &ytRoute{body: `[1,1,200,"USA"]`},
			wantStatus: StatusUnlocked, wantRegion: "US", wantReason: "youtube_premium_ok", wantSource: "youtube_premium+gpol", wantCSV: "√ US",
		},
		{
			name: "non-CN primary against CN landing without corroboration",
			land: "CN", prem: ytRoute{body: premUS}, sw: ytRoute{status: 502},
			policies:   &ytRoute{body: `[1,1,200,"CHN"]`},
			wantStatus: StatusError, wantReason: "region_conflict", wantCategory: "证据不足",
		},
		{
			name: "missing primary corroborated by sw plus policies",
			land: "JP", prem: ytRoute{body: ytPremHTML("YouTube Premium", "", `{"HL":"en"}`, "", `{}`)}, sw: ytRoute{body: ytSWPayload("JP", "JP")},
			policies:   &ytRoute{body: `[1,1,200,"JPN"]`},
			wantStatus: StatusUnlocked, wantRegion: "JP", wantReason: "youtube_premium_ok", wantSource: "youtube_sw+gpol", wantCSV: "√ JP",
		},
		{
			name: "missing primary with sw vs policies conflict",
			land: "US", prem: ytRoute{body: ytPremHTML("YouTube Premium", "", `{"HL":"en"}`, "", `{}`)}, sw: ytRoute{body: ytSWPayload("JP", "JP")},
			policies:   &ytRoute{body: `[1,1,200,"USA"]`},
			wantStatus: StatusError, wantReason: "region_conflict", wantCategory: "证据不足",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			routes := map[string]ytRoute{
				"www.youtube.com /premium":    tc.prem,
				"www.youtube.com /sw.js_data": tc.sw,
			}
			if tc.policies != nil {
				routes["policies.google.com /terms"] = *tc.policies
			}
			env, closeFn := newYouTubeTestEnv(t, tc.land, routes)
			defer closeFn()
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			defer cancel()
			got := detectYouTube(ctx, env)
			if got.Status != tc.wantStatus || got.Reason != tc.wantReason || got.Note != tc.wantNote {
				t.Fatalf("got status=%v reason=%q note=%q evidence=%q err=%v; want %v %q %q",
					got.Status, got.Reason, got.Note, got.Evidence, got.Err, tc.wantStatus, tc.wantReason, tc.wantNote)
			}
			if tc.wantRegion != "" && got.Region != tc.wantRegion {
				t.Fatalf("region=%q want %q (%+v)", got.Region, tc.wantRegion, got)
			}
			if tc.wantSource != "" && got.RegionSource != tc.wantSource {
				t.Fatalf("source=%q want %q", got.RegionSource, tc.wantSource)
			}
			if tc.wantCategory != "" && got.UncertainCategory() != tc.wantCategory {
				t.Fatalf("category=%q want %q (%+v)", got.UncertainCategory(), tc.wantCategory, got)
			}
			if got.RegionSource != "" {
				if got.Status == StatusError || !validISOAlpha2(got.Region) {
					t.Fatalf("RegionSource requires confirmed result with valid ISO-2 region: %+v", got)
				}
			}
			if got.Status != StatusUnlocked && strings.Contains(got.FormatCellWithRegion("√", "×", true), " "+got.Region) && got.Region != "" {
				t.Fatalf("non-unlocked cell leaked region suffix: %q", got.FormatCellWithRegion("√", "×", true))
			}
			if tc.wantCSV != "" {
				if cell := got.FormatCellWithRegion("√", "×", true); cell != tc.wantCSV {
					t.Fatalf("csv cell=%q want %q", cell, tc.wantCSV)
				}
			}
		})
	}
}

func TestYouTubeRiskRedirectAndTransportBoundaries(t *testing.T) {
	premUS := ytPremHTML("YouTube Premium", "", `{"INNERTUBE_CONTEXT_GL":"US"}`, "", `{}`)
	for _, tc := range []struct {
		name         string
		prem         ytRoute
		swBody       string
		wantReason   string
		wantCategory string
		wantOutcome  string
	}{
		{
			name:       "sorry redirect wins over healthy sw",
			prem:       ytRoute{redirect: "https://www.youtube.com/sorry/index?continue=https%3A%2F%2Fwww.youtube.com%2Fpremium&q=sentinel_query"},
			swBody:     ytSWPayload("US", "US"),
			wantReason: "bot_detected", wantCategory: "风控", wantOutcome: "unknown",
		},
		{
			name:       "google sorry host",
			prem:       ytRoute{redirect: "https://www.google.com/sorry/index?continue=x"},
			wantReason: "bot_detected", wantCategory: "风控", wantOutcome: "unknown",
		},
		{
			name:       "inline unusual traffic captcha",
			prem:       ytRoute{body: `<html><head><title>https://www.youtube.com/sorry/</title></head><body><p>Our systems have detected unusual traffic from your computer network.</p><div class="g-recaptcha"></div><form id="captcha-form"></form></body></html>`},
			wantReason: "bot_detected", wantCategory: "风控", wantOutcome: "unknown",
		},
		{
			name:       "consent wall not request error",
			prem:       ytRoute{redirect: "https://consent.youtube.com/m?continue=https%3A%2F%2Fwww.youtube.com%2Fpremium&gl=DE"},
			wantReason: "consent_redirect", wantCategory: "证据不足", wantOutcome: "unknown",
		},
		{
			name:       "consent inline html",
			prem:       ytRoute{redirect: "https://consent.youtube.com/ml?continue=x&gl=XX"},
			wantReason: "consent_redirect", wantCategory: "证据不足", wantOutcome: "unknown",
		},
		{
			name:       "google signin wall",
			prem:       ytRoute{redirect: "https://accounts.google.com/ServiceLogin?service=youtube"},
			wantReason: "signin_redirect", wantCategory: "证据不足", wantOutcome: "unknown",
		},
		{
			name:       "edge challenge",
			prem:       ytRoute{body: `<html><head><title>Just a moment...</title></head><body>cf_chl_opt</body></html>`},
			wantReason: "challenge", wantCategory: "风控", wantOutcome: "unknown",
		},
		{
			name: "429 with premium decoy body",
			prem: ytRoute{status: 429, body: premUS}, swBody: ytSWPayload("US", "US"),
			wantReason: "rate_limited", wantCategory: "风控", wantOutcome: "unknown",
		},
		{
			name:       "403 with region decoy body",
			prem:       ytRoute{status: 403, body: premUS},
			wantReason: "forbidden_ambiguous", wantCategory: "风控", wantOutcome: "unknown",
		},
		{
			name:       "503",
			prem:       ytRoute{status: 503, body: premUS},
			wantReason: "http_error", wantCategory: "请求失败", wantOutcome: "unknown",
		},
		{
			name:       "http downgrade",
			prem:       ytRoute{redirect: "http://www.youtube.com/premium"},
			wantReason: "foreign_redirect", wantCategory: "请求失败", wantOutcome: "unknown",
		},
		{
			name:       "nonstandard port",
			prem:       ytRoute{redirect: "https://www.youtube.com:8443/premium"},
			wantReason: "foreign_redirect", wantCategory: "请求失败", wantOutcome: "unknown",
		},
		{
			name:       "userinfo redirect",
			prem:       ytRoute{redirect: "https://www.youtube.com@evil.example/premium"},
			wantReason: "foreign_redirect", wantCategory: "请求失败", wantOutcome: "unknown",
		},
		{
			name:       "foreign host with premium body",
			prem:       ytRoute{redirect: "https://foreign.example/premium"},
			wantReason: "foreign_redirect", wantCategory: "请求失败", wantOutcome: "unknown",
		},
		{
			name:       "mid-body truncation before conclusion",
			prem:       ytRoute{body: `<html><head><title>YouTube Premium</title><script>ytcfg.set({"INNERTUBE_CONTEXT_GL":"US"});</script></head><body><script>var ytInitialData = {"x":"`, hijackCut: true},
			wantReason: "request_error", wantCategory: "请求失败", wantOutcome: "network_error",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			routes := ytBaseRoutes("", tc.swBody)
			routes["www.youtube.com /premium"] = tc.prem
			routes["foreign.example /premium"] = ytRoute{body: premUS}
			routes["consent.youtube.com /m"] = ytRoute{body: `<html><title>Before you continue to YouTube</title></html>`}
			routes["consent.youtube.com /ml"] = ytRoute{body: `<html><title>Before you continue</title></html>`}
			routes["accounts.google.com /ServiceLogin"] = ytRoute{body: `<html><title>Sign in - Google Accounts</title></html>`}
			env, closeFn := newYouTubeTestEnv(t, "US", routes)
			defer closeFn()
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			defer cancel()
			got := detectYouTube(ctx, env)
			if got.Status != StatusError || got.Reason != tc.wantReason {
				t.Fatalf("got %+v want error %q", got, tc.wantReason)
			}
			if got.UncertainCategory() != tc.wantCategory {
				t.Fatalf("category=%q want %q (%+v)", got.UncertainCategory(), tc.wantCategory, got)
			}
			if got.Outcome() != tc.wantOutcome {
				t.Fatalf("outcome=%q want %q (%+v)", got.Outcome(), tc.wantOutcome, got)
			}
			blob := got.Evidence
			if got.Err != nil {
				blob += " " + got.Err.Error()
			}
			if strings.Contains(blob, "sentinel_query") {
				t.Fatalf("redirect query leaked into evidence/error: %q", blob)
			}
			if tc.name == "mid-body truncation before conclusion" && !isTransientNetError(got.Err) {
				t.Fatalf("summary error lost Unwrap for transient retry: %T %v", got.Err, got.Err)
			}
		})
	}
}

func TestYouTubeConclusiveBeforeTruncationAndTimeout(t *testing.T) {
	t.Run("closed html no-premium survives trailer cut", func(t *testing.T) {
		body := ytPremHTML("YouTube Premium", "", `{"INNERTUBE_CONTEXT_GL":"RU"}`, `<p>Premium is not available in your country</p>`, `{}`)
		routes := ytBaseRoutes("", ytSWPayload("RU", "RU"))
		routes["www.youtube.com /premium"] = ytRoute{body: body, hijackCut: true}
		env, closeFn := newYouTubeTestEnv(t, "RU", routes)
		defer closeFn()
		got := detectYouTube(context.Background(), env)
		if got.Status != StatusUnlocked || got.Note != "无会员" || got.Region != "RU" {
			t.Fatalf("conclusive page lost after trailer cut: %+v", got)
		}
	})

	t.Run("timeout classified as timeout and retryable", func(t *testing.T) {
		routes := ytBaseRoutes("", "")
		routes["www.youtube.com /premium"] = ytRoute{body: "ok", delay: 2 * time.Second}
		routes["www.youtube.com /sw.js_data"] = ytRoute{body: ytSWPayload("US", "US")}
		env, closeFn := newYouTubeTestEnv(t, "US", routes)
		defer closeFn()
		ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
		defer cancel()
		got := detectYouTube(ctx, env)
		if got.Status != StatusError || got.Reason != "timeout" || got.UncertainCategory() != "超时" || got.Outcome() != "network_error" {
			t.Fatalf("timeout misclassified: %+v category=%q outcome=%q", got, got.UncertainCategory(), got.Outcome())
		}
		if !errors.Is(got.Err, context.DeadlineExceeded) {
			t.Fatalf("DeadlineExceeded not preserved: %v", got.Err)
		}
	})

	t.Run("dial reset classified as request_error", func(t *testing.T) {
		tr := &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				return nil, &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNRESET}
			},
		}
		defer tr.CloseIdleConnections()
		got := detectYouTube(context.Background(), &SharedEnv{LandingCountry: "US", BaseTransport: tr})
		if got.Status != StatusError || got.UncertainCategory() != "请求失败" || got.Outcome() != "network_error" || !isTransientNetError(got.Err) {
			t.Fatalf("reset misclassified: %+v cat=%q out=%q", got, got.UncertainCategory(), got.Outcome())
		}
	})

	t.Run("parent cancel is skipped not uncertain", func(t *testing.T) {
		routes := ytBaseRoutes("", "")
		routes["www.youtube.com /premium"] = ytRoute{delay: time.Second}
		env, closeFn := newYouTubeTestEnv(t, "US", routes)
		defer closeFn()
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		got := detectYouTube(ctx, env)
		if got.Outcome() != "skipped" || got.UncertainCategory() != "" {
			t.Fatalf("canceled context became uncertain: %+v out=%q cat=%q", got, got.Outcome(), got.UncertainCategory())
		}
	})
}

func TestYouTubeNeutralCookiesJarAndLanguage(t *testing.T) {
	var premHits atomic.Int32
	premBody := ytPremHTML("YouTube Premium", "", `{"INNERTUBE_CONTEXT_GL":"NL"}`, "", `{}`)
	routes := map[string]ytRoute{
		"www.youtube.com /premium": {
			body: premBody,
			onReq: func(r *http.Request) {
				hit := premHits.Add(1)
				if r.URL.Query().Get("hl") != "en" {
					t.Errorf("missing hl=en: %s", r.URL.RawQuery)
				}
				cookie := r.Header.Get("Cookie")
				for _, banned := range []string{"GPS=", "VISITOR_PRIVACY_METADATA", "BiCUU3-5Gdk", "CONSENT=YES", "CgJERRIEEgAgYQ"} {
					if strings.Contains(cookie, banned) {
						t.Errorf("country/session-pinned cookie %q sent: %q", banned, cookie)
					}
				}
				if hit == 1 {
					if !strings.Contains(cookie, "SOCS=CAI") || !strings.Contains(cookie, "PREF=hl=en") {
						t.Errorf("neutral consent/lang cookie missing: %q", cookie)
					}
					return
				}
				c, err := r.Cookie("YT_JAR_TEST")
				if err != nil || c.Value != "srv-set" {
					t.Errorf("cookie jar did not return server cookie: %v (%q)", err, cookie)
				}
			},
		},
		"www.youtube.com /sw.js_data": {
			body: ytSWPayload("NL", "NL"),
			onReq: func(r *http.Request) {
				c := r.Header.Get("Cookie")
				if strings.Contains(c, "VISITOR_PRIVACY_METADATA") || strings.Contains(c, "GPS=") {
					t.Errorf("pinned cookie sent to sw.js_data: %q", c)
				}
			},
		},
	}
	// 首次 /premium 返回同站跳转并下发服务端 Cookie，第二次须由 Jar 带回；同时验证无硬编码旧会话 Cookie。
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		key := r.Host + " " + r.URL.Path
		rt := routes[key]
		if key == "www.youtube.com /premium" && premHits.Load() == 0 {
			rt.onReq(r)
			http.SetCookie(w, &http.Cookie{Name: "YT_JAR_TEST", Value: "srv-set", Path: "/", Secure: true})
			http.Redirect(w, r, "https://www.youtube.com/premium?hl=en&step=2", http.StatusFound)
			return
		}
		rt.onReq(r)
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, rt.body)
	}))
	defer srv.Close()
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, srv.Listener.Addr().String())
		},
	}
	defer tr.CloseIdleConnections()
	got := detectYouTube(context.Background(), &SharedEnv{LandingCountry: "NL", BaseTransport: tr})
	if got.Status != StatusUnlocked || got.Region != "NL" || premHits.Load() != 2 {
		t.Fatalf("cookie jar / redirect flow failed: hits=%d %+v", premHits.Load(), got)
	}
}

func TestYouTubeEarlyStopCancelsHungSWWithoutGrace(t *testing.T) {
	head := `<script>var ytInitialData = {};</script><title>YouTube Premium</title><script>ytcfg.set({"INNERTUBE_CONTEXT_GL":"TW"});</script>`
	var swStarted atomic.Bool
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "www.youtube.com" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.URL.Path == "/sw.js_data" {
			swStarted.Store(true)
			<-r.Context().Done()
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, head+strings.Repeat(" ", 300*1024-len(head)))
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		<-r.Context().Done()
	}))
	defer srv.Close()
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, srv.Listener.Addr().String())
		},
	}
	defer tr.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	start := time.Now()
	got := detectYouTube(ctx, &SharedEnv{LandingCountry: "TW", BaseTransport: tr})
	elapsed := time.Since(start)
	if got.Status != StatusUnlocked || got.Region != "TW" || got.Note != "" {
		t.Fatalf("early-stop result=%+v", got)
	}
	// 健康完整 /premium 最多只付 150ms 快等窗口，不落入 900ms 宽限或吃满 1500ms ctx（与既有 <1200ms 契约对齐）。
	if elapsed >= 1150*time.Millisecond {
		t.Fatalf("healthy early stop waited on hung sw: %v (swStarted=%v)", elapsed, swStarted.Load())
	}
}

func TestYouTubeSWGraceForUncorroboratedCases(t *testing.T) {
	premUnver := ytPremHTML("YouTube Premium", "", `{"INNERTUBE_CONTEXT_GL":"TR"}`, `<p>We couldn't verify your country</p>`, `{}`)
	t.Run("sw arriving within grace corroborates", func(t *testing.T) {
		routes := ytBaseRoutes(premUnver, "")
		routes["www.youtube.com /sw.js_data"] = ytRoute{body: ytSWPayload("TR", "TR"), delay: 150 * time.Millisecond}
		env, closeFn := newYouTubeTestEnv(t, "TR", routes)
		defer closeFn()
		start := time.Now()
		got := detectYouTube(context.Background(), env)
		if got.Status != StatusUnlocked || got.Note != "会员未核实" || got.Region != "TR" || got.RegionSource != "youtube_premium+sw" {
			t.Fatalf("sw within grace not used: %+v", got)
		}
		if elapsed := time.Since(start); elapsed >= 800*time.Millisecond {
			t.Fatalf("unexpected delay: %v", elapsed)
		}
	})
	t.Run("hung sw bounded by grace", func(t *testing.T) {
		routes := ytBaseRoutes(premUnver, "")
		routes["www.youtube.com /sw.js_data"] = ytRoute{body: ytSWPayload("TR", "TR"), delay: 5 * time.Second}
		routes["policies.google.com /terms"] = ytRoute{body: "none"}
		env, closeFn := newYouTubeTestEnv(t, "US", routes)
		defer closeFn()
		start := time.Now()
		got := detectYouTube(context.Background(), env)
		elapsed := time.Since(start)
		if got.Status != StatusError || got.Reason != "country_unverified" {
			t.Fatalf("hung sw produced %+v", got)
		}
		if elapsed < youTubeSWGrace-150*time.Millisecond || elapsed >= 2*time.Second {
			t.Fatalf("sw grace not bounded around %v: %v", youTubeSWGrace, elapsed)
		}
	})
}
