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
	"sync"
	"syscall"
	"testing"
	"time"
)

type spotRoute struct {
	status    int
	body      string
	redirect  string
	cookies   []string
	delay     time.Duration
	hijackCut bool
	onReq     func(*http.Request)
}

func spotAccHTML(cc string) string {
	return `<!doctype html><html id="app"><head><title>Login - Spotify</title></head><body>` +
		`<script defer src="https://accounts.scdn.co/sso/js/indexReact.js" sp-bootstrap></script>` +
		`<meta id="bootstrap-data" sp-bootstrap-data='{"deviceId":"sp_sentinel_device","session":{"accessToken":"sp_sentinel_token"},"geoLocationCountryCode":"` + cc + `","flowCtx":"sp_sentinel_flow"}' sp-component="login">` +
		`</body></html>`
}

func spotPremHTML(cc string) string {
	return `<!doctype html><html><head><title>Spotify Premium</title>` +
		`<meta property="og:site_name" content="Spotify">` +
		`<link rel="canonical" href="https://www.spotify.com/` + strings.ToLower(cc) + `/premium/">` +
		`</head><body><h1>Get Premium</h1></body></html>`
}

func newSpotifyTestEnv(t *testing.T, land string, routes map[string]spotRoute) (*SharedEnv, func()) {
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
		if rt.delay > 0 {
			select {
			case <-time.After(rt.delay):
			case <-r.Context().Done():
				return
			}
		}
		for _, c := range rt.cookies {
			w.Header().Add("Set-Cookie", c)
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
			_, _ = fmt.Fprintf(rw, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(rt.body)+2048, rt.body)
			_ = rw.Flush()
			return
		}
		st := rt.status
		if st == 0 {
			st = http.StatusOK
		}
		if strings.HasPrefix(strings.TrimSpace(rt.body), "{") {
			w.Header().Set("Content-Type", "application/json")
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
	return &SharedEnv{LandingCountry: land, BaseTransport: tr}, func() {
		tr.CloseIdleConnections()
		srv.Close()
	}
}

func spotHealthyRoutes(cc string) map[string]spotRoute {
	low := strings.ToLower(cc)
	return map[string]spotRoute{
		"www.spotify.com /premium/": {
			redirect: "/" + low + "/premium/",
			cookies:  []string{"sp_m=" + low + "; Path=/; Secure"},
		},
		"www.spotify.com /" + low + "/premium/": {body: spotPremHTML(cc)},
		"spclient.wg.spotify.com /signup/public/v1/account/": {
			body: fmt.Sprintf(`{"status":1,"country":%q}`, cc),
		},
		"accounts.spotify.com /status": {body: spotAccHTML(cc)},
	}
}

func TestSpotifyMarketSegmentAndCookies(t *testing.T) {
	for _, tc := range []struct {
		seg, cc, state string
	}{
		{"us", "US", "ok"},
		{"ng", "NG", "ok"},
		{"IN", "IN", "ok"},
		{"tr-tr", "TR", "ok"},
		{"us-en", "US", "ok"},
		{"tw-zh", "TW", "ok"},
		{"hk-en", "HK", "ok"},
		{"jp-ja", "JP", "ok"},
		{"us-es", "US", "ambig"},
		{"br-pt", "BR", "ambig"},
		{"pt-br", "PT", "ambig"},
		{"sa-ar", "SA", "ambig"},
		{"es-419", "ES", "ambig"},
		{"int", "", "nonstd"},
		{"INT", "", "nonstd"},
		{"intl", "", "nonstd"},
		{"row", "", "nonstd"},
		{"latam", "", "nonstd"},
		{"uk", "GB", "ok"},
		{"UK", "GB", "ok"},
		{"uk-en", "GB", "ok"},
		{"uk-gb", "GB", "ok"},
		{"gb-uk", "GB", "ok"},
		{"ua-uk", "UA", "ok"},
		{"uk-ua", "GB", "ambig"},
		{"en", "", "invalid"},
		{"zh", "", "invalid"},
		{"xx", "", "invalid"},
		{"", "", "-"},
	} {
		got := parseSpotifyMarketSegment(tc.seg)
		if got.cc != tc.cc || got.state != tc.state {
			t.Errorf("segment %q = (%q,%q), want (%q,%q)", tc.seg, got.cc, got.state, tc.cc, tc.state)
		}
	}
	for _, tc := range []struct {
		name, cname, val, cc, state string
	}{
		{"sp_m short", "sp_m", "ng", "NG", "ok"},
		{"sp_m locale", "sp_m", "tr-tr", "TR", "ok"},
		{"sp_m int", "sp_m", "INT", "", "nonstd"},
		{"sp_m UK storefront market", "sp_m", "UK", "GB", "ok"},
		{"spot urlencoded json", "spot", "%7B%22t%22%3A1654684841%2C%22m%22%3A%22ng%22%2C%22p%22%3Anull%7D", "NG", "ok"},
		{"spot malformed", "spot", "%7Bbroken", "", "-"},
		{"unrelated cookie", "sp_t", "us", "", "-"},
	} {
		got := spotifyCookieRegion(&http.Cookie{Name: tc.cname, Value: tc.val})
		if got.cc != tc.cc || got.state != tc.state {
			t.Errorf("%s = (%q,%q), want (%q,%q)", tc.name, got.cc, got.state, tc.cc, tc.state)
		}
	}
	var merged spotRegion
	mergeSpotRegion(&merged, spotRegion{cc: "US", state: "ok"})
	mergeSpotRegion(&merged, spotRegion{cc: "DE", state: "ok"})
	if merged.state != "ambig" {
		t.Fatalf("conflicting cookies merged to %+v", merged)
	}
}

func TestSpotifyAccountsBootstrapParsing(t *testing.T) {
	for _, tc := range []struct {
		name, body, cc, state string
	}{
		{"single-quoted bootstrap", spotAccHTML("IN"), "IN", "ok"},
		{"double-quoted entities", `<meta id="bootstrap-data" sp-bootstrap-data="{&quot;geoLocationCountryCode&quot;:&quot;tw&quot;}">`, "TW", "ok"},
		{"top-level json", `{"geoLocationCountryCode":"de","other":"x"}`, "DE", "ok"},
		{"country dropdown decoy", `<html><select><option value="US">United States</option></select><script>var countries=[{"country":"US"}];</script></html>`, "", "no_geo"},
		{"uk alias rejected", `{"geoLocationCountryCode":"UK"}`, "", "invalid"},
		{"pseudo code rejected", spotAccHTML("XX"), "", "invalid"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cc, st := parseSpotifyAccountsGeo([]byte(tc.body))
			if cc != tc.cc || st != tc.state {
				t.Fatalf("got (%q,%q) want (%q,%q)", cc, st, tc.cc, tc.state)
			}
		})
	}
}

func TestSpotifyDecisionMatrix(t *testing.T) {
	whyRoutes := func(path string) map[string]spotRoute {
		return map[string]spotRoute{
			"www.spotify.com /premium/": {redirect: path},
			"www.spotify.com /why-not-available/": {
				body: `<html><head><title>Spotify</title></head><body><h1>Spotify is currently not available in your country</h1></body></html>`,
			},
			"www.spotify.com /int/why-not-available/": {
				body: `<html><head><title>Spotify</title></head><body><h1>Spotify is currently not available in your country</h1></body></html>`,
			},
			"spclient.wg.spotify.com /signup/public/v1/account/": {status: 401, body: `{"error":{"status":401,"message":"sp_sentinel_key_error"}}`},
			"accounts.spotify.com /status":                       {body: `<html><title>Login - Spotify</title></html>`},
		}
	}

	for _, tc := range []struct {
		name         string
		land         string
		mutate       func(map[string]spotRoute)
		base         string // healthy CC / why / why_int
		wantStatus   Status
		wantCC       string
		wantNote     string
		wantReason   string
		wantSource   string
		wantCat      string
		wantCSV      string
		wantEvidence string
		noLeak       []string
	}{
		{
			name: "relative redirect status1 without launched flag", base: "US",
			wantStatus: StatusUnlocked, wantCC: "US", wantReason: "spotify_signup_ok",
			wantSource: "spotify_signup_api+accounts+web", wantCSV: "√ US",
			wantEvidence: "web:ok/full/US.both/r:US.ok/c:US.ok.b0.t0.h2.",
			noLeak:       []string{"sp_sentinel_device", "sp_sentinel_token", "sp_sentinel_flow"},
		},
		{
			name: "uk storefront route and sp_m corroborate GB when api forbidden", base: "GB",
			mutate: func(r map[string]spotRoute) {
				r["www.spotify.com /premium/"] = spotRoute{redirect: "/uk/premium/", cookies: []string{"sp_m=uk; Path=/; Secure"}}
				delete(r, "www.spotify.com /gb/premium/")
				r["www.spotify.com /uk/premium/"] = spotRoute{body: spotPremHTML("UK")}
				r["spclient.wg.spotify.com /signup/public/v1/account/"] = spotRoute{status: 403, body: `{"error":"forbidden"}`}
			},
			wantStatus: StatusUnlocked, wantCC: "GB", wantNote: "注册未核实", wantReason: "spotify_signup_unverified",
			wantSource: "spotify_web_market+accounts", wantCSV: "√(注册未核实) GB",
			wantEvidence: "web:ok/full/GB.both/r:GB.ok/c:GB.ok.b0.t0.h2.",
			noLeak:       []string{"sp_sentinel_device", "sp_sentinel_token", "sp_sentinel_flow"},
		},
		{
			name: "ua-uk ukrainian locale keeps UA when api forbidden", base: "UA",
			mutate: func(r map[string]spotRoute) {
				r["www.spotify.com /premium/"] = spotRoute{redirect: "/ua-uk/premium/", cookies: []string{"sp_m=ua-uk; Path=/; Secure"}}
				delete(r, "www.spotify.com /ua/premium/")
				r["www.spotify.com /ua-uk/premium/"] = spotRoute{body: `<html><head><title>Spotify Premium</title><link rel="canonical" href="https://www.spotify.com/ua-uk/premium/"></head><body><h1>Get Premium</h1></body></html>`}
				r["spclient.wg.spotify.com /signup/public/v1/account/"] = spotRoute{status: 403, body: `{"error":"forbidden"}`}
			},
			wantStatus: StatusUnlocked, wantCC: "UA", wantNote: "注册未核实", wantReason: "spotify_signup_unverified",
			wantSource: "spotify_web_market+accounts", wantCSV: "√(注册未核实) UA",
			wantEvidence: "web:ok/full/UA.both/r:UA.ok/c:UA.ok.b0.t0.h2.",
		},
		{
			name: "tr-tr cookie and explicit launch", base: "TR",
			mutate: func(r map[string]spotRoute) {
				r["www.spotify.com /premium/"] = spotRoute{redirect: "/tr-tr/premium/", cookies: []string{"sp_m=tr-tr; Path=/"}}
				delete(r, "www.spotify.com /tr/premium/")
				r["www.spotify.com /tr-tr/premium/"] = spotRoute{body: spotPremHTML("TR")}
				r["spclient.wg.spotify.com /signup/public/v1/account/"] = spotRoute{body: `{"status":311,"country":"TR","is_country_launched":true}`}
			},
			wantStatus: StatusUnlocked, wantCC: "TR", wantReason: "spotify_signup_ok", wantSource: "spotify_signup_api+accounts+web", wantCSV: "√ TR",
		},
		{
			name: "IN launched is not locked", base: "IN",
			mutate: func(r map[string]spotRoute) {
				r["spclient.wg.spotify.com /signup/public/v1/account/"] = spotRoute{body: `{"status":311,"country":"IN","is_country_launched":true}`}
			},
			wantStatus: StatusUnlocked, wantCC: "IN", wantReason: "spotify_signup_ok", wantCSV: "√ IN",
		},
		{
			name: "status20 errors text never leaks", base: "FR",
			mutate: func(r map[string]spotRoute) {
				r["spclient.wg.spotify.com /signup/public/v1/account/"] = spotRoute{body: `{"status":20,"errors":{"email":"sp_sentinel_email_message"},"country":"FR","minimum_age":15}`}
			},
			wantStatus: StatusUnlocked, wantCC: "FR", wantReason: "spotify_signup_ok", wantCSV: "√ FR", noLeak: []string{"sp_sentinel_email_message"},
		},
		{
			name: "launched false locks even with US web route", base: "US",
			mutate: func(r map[string]spotRoute) {
				r["spclient.wg.spotify.com /signup/public/v1/account/"] = spotRoute{body: `{"status":1,"country":"CN","is_country_launched":false}`}
				r["accounts.spotify.com /status"] = spotRoute{body: spotAccHTML("CN")}
			},
			wantStatus: StatusLocked, wantCC: "CN", wantReason: "region_blocked",
		},
		{
			name: "status 120 locks", base: "US",
			mutate: func(r map[string]spotRoute) {
				r["spclient.wg.spotify.com /signup/public/v1/account/"] = spotRoute{body: `{"status":120,"country":"CN"}`}
				r["accounts.spotify.com /status"] = spotRoute{body: spotAccHTML("CN")}
			},
			wantStatus: StatusLocked, wantCC: "CN", wantReason: "region_blocked",
		},
		{
			name: "status 320 locks RU", base: "RU",
			mutate: func(r map[string]spotRoute) {
				r["spclient.wg.spotify.com /signup/public/v1/account/"] = spotRoute{body: `{"status":320,"country":"RU"}`}
				r["accounts.spotify.com /status"] = spotRoute{body: spotAccHTML("RU")}
			},
			wantStatus: StatusLocked, wantCC: "RU", wantReason: "region_blocked",
		},
		{
			// whyPath 的 429 必须仍归「限流」，不能被并成泛化的 http_error（B5）
			name: "why-not-available 429 stays rate_limited", base: "why",
			mutate: func(r map[string]spotRoute) {
				r["www.spotify.com /why-not-available/"] = spotRoute{status: 429, body: `<html><title>Spotify</title></html>`}
			},
			wantStatus: StatusError, wantReason: "rate_limited", wantCat: "风控",
		},
		{
			// whyPath 的 403 必须归「模糊拒绝」，而不是泛化的 http_error（B5）
			name: "why-not-available 403 stays forbidden_ambiguous", base: "why",
			mutate: func(r map[string]spotRoute) {
				r["www.spotify.com /why-not-available/"] = spotRoute{status: 403, body: `<html><title>Spotify</title></html>`}
			},
			wantStatus: StatusError, wantReason: "forbidden_ambiguous", wantCat: "风控",
		},
		{
			name: "why-not-available alone is not locked", base: "why",
			wantStatus: StatusError, wantReason: "suspect_region", wantCat: "证据不足", noLeak: []string{"sp_sentinel_key_error"},
		},
		{
			name: "int why-not-available contradicted by launched IT", base: "why_int",
			mutate: func(r map[string]spotRoute) {
				r["spclient.wg.spotify.com /signup/public/v1/account/"] = spotRoute{body: `{"status":1,"country":"IT"}`}
				r["accounts.spotify.com /status"] = spotRoute{body: spotAccHTML("IT")}
			},
			wantStatus: StatusUnlocked, wantCC: "IT", wantNote: "网页异常", wantReason: "spotify_web_anomaly",
			wantSource: "spotify_signup_api+accounts", wantCSV: "√(网页异常) IT",
		},
		{
			name: "why-not-available with api vs accounts conflict", base: "why_int",
			mutate: func(r map[string]spotRoute) {
				r["spclient.wg.spotify.com /signup/public/v1/account/"] = spotRoute{body: `{"status":1,"country":"IT"}`}
				r["accounts.spotify.com /status"] = spotRoute{body: spotAccHTML("DE")}
			},
			wantStatus: StatusError, wantReason: "region_conflict", wantCat: "证据不足",
		},
		{
			name: "why-not-available corroborated CN", base: "why",
			mutate: func(r map[string]spotRoute) {
				rt := r["www.spotify.com /premium/"]
				rt.cookies = []string{"sp_m=cn; Path=/"}
				r["www.spotify.com /premium/"] = rt
				r["accounts.spotify.com /status"] = spotRoute{body: spotAccHTML("CN")}
			},
			wantStatus: StatusLocked, wantCC: "CN", wantReason: "region_blocked",
		},
		{
			name: "why-not-available with CN cookie alone stays suspect", base: "why",
			mutate: func(r map[string]spotRoute) {
				rt := r["www.spotify.com /premium/"]
				rt.cookies = []string{"sp_m=cn; Path=/"}
				r["www.spotify.com /premium/"] = rt
			},
			wantStatus: StatusError, wantCC: "CN", wantReason: "suspect_region", wantCat: "证据不足",
		},
		{
			name: "INT cookie and int route never unlocked", base: "US",
			mutate: func(r map[string]spotRoute) {
				r["www.spotify.com /premium/"] = spotRoute{redirect: "/int/premium/", cookies: []string{"sp_m=INT; Path=/"}}
				delete(r, "www.spotify.com /us/premium/")
				r["www.spotify.com /int/premium/"] = spotRoute{body: `<html><head><title>Spotify</title></head></html>`}
				r["spclient.wg.spotify.com /signup/public/v1/account/"] = spotRoute{status: 401, body: `{"error":"invalid key"}`}
				r["accounts.spotify.com /status"] = spotRoute{body: `<html></html>`}
			},
			wantStatus: StatusError, wantReason: "insufficient_evidence", wantCat: "证据不足",
		},
		{
			name: "api UK country rejected", base: "US",
			mutate: func(r map[string]spotRoute) {
				r["spclient.wg.spotify.com /signup/public/v1/account/"] = spotRoute{body: `{"status":1,"country":"UK"}`}
				r["accounts.spotify.com /status"] = spotRoute{body: spotAccHTML("GB")}
			},
			wantStatus: StatusError, wantReason: "invalid_region", wantCat: "证据不足",
		},
		{
			name: "api vs accounts conflict", base: "US",
			mutate: func(r map[string]spotRoute) {
				r["accounts.spotify.com /status"] = spotRoute{body: spotAccHTML("DE")}
			},
			wantStatus: StatusError, wantReason: "region_conflict", wantCat: "证据不足",
		},
		{
			name: "api vs unambiguous web market conflict", base: "DE",
			mutate: func(r map[string]spotRoute) {
				r["spclient.wg.spotify.com /signup/public/v1/account/"] = spotRoute{body: `{"status":1,"country":"NL"}`}
				r["accounts.spotify.com /status"] = spotRoute{body: spotAccHTML("NL")}
			},
			wantStatus: StatusError, wantReason: "region_conflict", wantCat: "证据不足",
		},
		{
			name: "route vs cookie conflict", base: "DE",
			mutate: func(r map[string]spotRoute) {
				rt := r["www.spotify.com /premium/"]
				rt.cookies = []string{"sp_m=fr; Path=/"}
				r["www.spotify.com /premium/"] = rt
			},
			wantStatus: StatusError, wantReason: "region_conflict", wantCat: "证据不足",
		},
		{
			name: "pt-br path does not override BR api country", base: "BR",
			mutate: func(r map[string]spotRoute) {
				r["www.spotify.com /premium/"] = spotRoute{redirect: "/pt-br/premium/"}
				delete(r, "www.spotify.com /br/premium/")
				r["www.spotify.com /pt-br/premium/"] = spotRoute{body: spotPremHTML("BR")}
			},
			wantStatus: StatusUnlocked, wantCC: "BR", wantReason: "spotify_signup_ok", wantSource: "spotify_signup_api+accounts", wantCSV: "√ BR",
		},
		{
			name: "validated RU without explicit launch stays suspect", base: "RU",
			mutate: func(r map[string]spotRoute) {
				r["www.spotify.com /premium/"] = spotRoute{redirect: "/ru/premium/", cookies: []string{"sp_m=ru; Path=/"}}
			},
			wantStatus: StatusError, wantCC: "RU", wantReason: "suspect_region", wantCat: "证据不足",
		},
		{
			name: "explicitly relaunched RU trusts launch flag", base: "RU",
			mutate: func(r map[string]spotRoute) {
				r["www.spotify.com /premium/"] = spotRoute{redirect: "/ru/premium/", cookies: []string{"sp_m=ru; Path=/"}}
				r["spclient.wg.spotify.com /signup/public/v1/account/"] = spotRoute{body: `{"status":1,"country":"RU","is_country_launched":true}`}
			},
			wantStatus: StatusUnlocked, wantCC: "RU", wantReason: "spotify_signup_ok", wantSource: "spotify_signup_api+accounts+web", wantCSV: "√ RU",
		},
		{
			name: "key rotation falls back to web plus accounts", base: "CA",
			mutate: func(r map[string]spotRoute) {
				r["spclient.wg.spotify.com /signup/public/v1/account/"] = spotRoute{status: 400, body: `{"error":"key expired"}`}
			},
			wantStatus: StatusUnlocked, wantCC: "CA", wantNote: "注册未核实", wantReason: "spotify_signup_unverified",
			wantSource: "spotify_web_market+accounts", wantCSV: "√(注册未核实) CA",
		},
		{
			name: "api 429 with web dual signal and acc no_geo", base: "SE",
			mutate: func(r map[string]spotRoute) {
				r["spclient.wg.spotify.com /signup/public/v1/account/"] = spotRoute{status: 429, body: `rate limited`}
				r["accounts.spotify.com /status"] = spotRoute{body: `<html></html>`}
			},
			wantStatus: StatusUnlocked, wantCC: "SE", wantNote: "注册未核实", wantReason: "spotify_signup_unverified",
			wantSource: "spotify_web_market", wantCSV: "√(注册未核实) SE",
		},
		{
			name: "api 429 with weak single route stays rate limited", base: "SE",
			mutate: func(r map[string]spotRoute) {
				r["www.spotify.com /premium/"] = spotRoute{redirect: "/se/premium/"}
				r["www.spotify.com /se/premium/"] = spotRoute{body: `<html><body>loading</body></html>`}
				r["spclient.wg.spotify.com /signup/public/v1/account/"] = spotRoute{status: 429, body: `rate limited`}
				r["accounts.spotify.com /status"] = spotRoute{body: `<html></html>`}
			},
			wantStatus: StatusError, wantReason: "rate_limited", wantCat: "风控",
		},
		{
			name: "unknown business status not treated as yes", base: "US",
			mutate: func(r map[string]spotRoute) {
				r["www.spotify.com /premium/"] = spotRoute{body: `<html><body>shell</body></html>`}
				r["spclient.wg.spotify.com /signup/public/v1/account/"] = spotRoute{body: `{"status":999,"country":"US"}`}
				r["accounts.spotify.com /status"] = spotRoute{body: `<html></html>`}
			},
			wantStatus: StatusError, wantReason: "insufficient_evidence", wantCat: "证据不足",
		},
		{
			name: "api without country uses matching accounts geo", base: "JP",
			mutate: func(r map[string]spotRoute) {
				r["spclient.wg.spotify.com /signup/public/v1/account/"] = spotRoute{body: `{"status":1}`}
			},
			wantStatus: StatusUnlocked, wantCC: "JP", wantReason: "spotify_signup_ok", wantSource: "spotify_accounts+api", wantCSV: "√ JP",
		},
		{
			name: "api without country uses matching web dual signal", base: "AU",
			mutate: func(r map[string]spotRoute) {
				r["spclient.wg.spotify.com /signup/public/v1/account/"] = spotRoute{body: `{"status":1}`}
				r["accounts.spotify.com /status"] = spotRoute{body: `<html></html>`}
			},
			wantStatus: StatusUnlocked, wantCC: "AU", wantReason: "spotify_signup_ok", wantSource: "spotify_web_market+api", wantCSV: "√ AU",
		},
		{
			name: "api without any country evidence", base: "US",
			mutate: func(r map[string]spotRoute) {
				r["www.spotify.com /premium/"] = spotRoute{body: `<html><head><title>Spotify Premium</title></head></html>`}
				r["spclient.wg.spotify.com /signup/public/v1/account/"] = spotRoute{body: `{"status":1}`}
				r["accounts.spotify.com /status"] = spotRoute{body: `<html></html>`}
			},
			wantStatus: StatusError, wantReason: "no_region", wantCat: "证据不足",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var routes map[string]spotRoute
			switch tc.base {
			case "why":
				routes = whyRoutes("/why-not-available/")
			case "why_int":
				routes = whyRoutes("/int/why-not-available/")
			default:
				routes = spotHealthyRoutes(tc.base)
			}
			if tc.mutate != nil {
				tc.mutate(routes)
			}
			land := tc.land
			if land == "" {
				land = tc.base
			}
			env, closeFn := newSpotifyTestEnv(t, land, routes)
			defer closeFn()
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			defer cancel()
			got := detectSpotify(ctx, env)
			if got.Status != tc.wantStatus || got.Reason != tc.wantReason || got.Note != tc.wantNote {
				t.Fatalf("got status=%v reason=%q note=%q evidence=%q err=%v; want %v %q %q",
					got.Status, got.Reason, got.Note, got.Evidence, got.Err, tc.wantStatus, tc.wantReason, tc.wantNote)
			}
			if tc.wantCC != "" && got.Region != tc.wantCC {
				t.Fatalf("region=%q want %q (%+v)", got.Region, tc.wantCC, got)
			}
			if tc.wantSource != "" && got.RegionSource != tc.wantSource {
				t.Fatalf("source=%q want %q", got.RegionSource, tc.wantSource)
			}
			if tc.wantCat != "" && got.UncertainCategory() != tc.wantCat {
				t.Fatalf("category=%q want %q", got.UncertainCategory(), tc.wantCat)
			}
			if got.RegionSource != "" && (got.Status == StatusError || !validISOAlpha2(got.Region)) {
				t.Fatalf("RegionSource requires confirmed result with valid region: %+v", got)
			}
			if tc.wantCSV != "" {
				if cell := got.FormatCellWithRegion("√", "×", true); cell != tc.wantCSV {
					t.Fatalf("csv cell=%q want %q", cell, tc.wantCSV)
				}
			}
			if tc.wantEvidence != "" && !strings.Contains(got.Evidence, tc.wantEvidence) {
				t.Fatalf("evidence=%q missing %q", got.Evidence, tc.wantEvidence)
			}
			blob := got.Evidence
			if got.Err != nil {
				blob += " " + got.Err.Error()
			}
			for _, secret := range tc.noLeak {
				if strings.Contains(blob, secret) {
					t.Fatalf("sensitive payload %q leaked: %q", secret, blob)
				}
			}
		})
	}
}

func TestSpotifyRiskRedirectAndTransportBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name        string
		mutate      func(map[string]spotRoute)
		wantReason  string
		wantCat     string
		wantOutcome string
	}{
		{
			name: "recaptcha fraud redirect wins over query",
			mutate: func(r map[string]spotRoute) {
				r["www.spotify.com /premium/"] = spotRoute{redirect: "https://open.spotify.com/recaptcha/fraud?sp_cid=sp_sentinel_cid"}
				r["spclient.wg.spotify.com /signup/public/v1/account/"] = spotRoute{body: `<html><title>Just a moment...</title>cf_chl</html>`}
				r["accounts.spotify.com /status"] = spotRoute{status: 403, body: `denied`}
			},
			wantReason: "challenge", wantCat: "风控", wantOutcome: "unknown",
		},
		{
			name: "edge challenge on web and api",
			mutate: func(r map[string]spotRoute) {
				r["www.spotify.com /premium/"] = spotRoute{body: `<html><head><title>Just a moment...</title></head><body>cf_chl_opt</body></html>`}
				r["spclient.wg.spotify.com /signup/public/v1/account/"] = spotRoute{body: `<html>verify to continue</html>`}
				r["accounts.spotify.com /status"] = spotRoute{status: 403}
			},
			wantReason: "challenge", wantCat: "风控", wantOutcome: "unknown",
		},
		{
			name: "login redirect plus api 403 not locked",
			mutate: func(r map[string]spotRoute) {
				r["www.spotify.com /premium/"] = spotRoute{redirect: "https://accounts.spotify.com/login?continue=sp_sentinel_continue"}
				r["spclient.wg.spotify.com /signup/public/v1/account/"] = spotRoute{status: 403, body: `{"status":403}`}
				r["accounts.spotify.com /status"] = spotRoute{body: `<html></html>`}
			},
			wantReason: "forbidden_ambiguous", wantCat: "风控", wantOutcome: "unknown",
		},
		{
			name: "429 everywhere",
			mutate: func(r map[string]spotRoute) {
				for k := range r {
					r[k] = spotRoute{status: 429, body: `rate limited`}
				}
			},
			wantReason: "rate_limited", wantCat: "风控", wantOutcome: "unknown",
		},
		{
			name: "503 everywhere",
			mutate: func(r map[string]spotRoute) {
				for k := range r {
					r[k] = spotRoute{status: 503, body: `unavailable`}
				}
			},
			wantReason: "http_error", wantCat: "请求失败", wantOutcome: "unknown",
		},
		{
			name: "http downgrade",
			mutate: func(r map[string]spotRoute) {
				r["www.spotify.com /premium/"] = spotRoute{redirect: "http://www.spotify.com/us/premium/"}
				r["spclient.wg.spotify.com /signup/public/v1/account/"] = spotRoute{redirect: "http://spclient.wg.spotify.com/signup/public/v1/account/"}
			},
			wantReason: "foreign_redirect", wantCat: "请求失败", wantOutcome: "unknown",
		},
		{
			name: "nonstandard port",
			mutate: func(r map[string]spotRoute) {
				r["www.spotify.com /premium/"] = spotRoute{redirect: "https://www.spotify.com:8443/us/premium/"}
				r["spclient.wg.spotify.com /signup/public/v1/account/"] = spotRoute{redirect: "https://spclient.wg.spotify.com:8443/"}
			},
			wantReason: "foreign_redirect", wantCat: "请求失败", wantOutcome: "unknown",
		},
		{
			name: "userinfo host spoof",
			mutate: func(r map[string]spotRoute) {
				r["www.spotify.com /premium/"] = spotRoute{redirect: "https://www.spotify.com@evil.example/premium/"}
				r["spclient.wg.spotify.com /signup/public/v1/account/"] = spotRoute{redirect: "https://evil.example/"}
			},
			wantReason: "foreign_redirect", wantCat: "请求失败", wantOutcome: "unknown",
		},
		{
			name: "api mid-json truncation and web reset",
			mutate: func(r map[string]spotRoute) {
				r["www.spotify.com /premium/"] = spotRoute{body: `<html><body>broken`, hijackCut: true}
				r["spclient.wg.spotify.com /signup/public/v1/account/"] = spotRoute{body: `{"status":1,"country":"US"`, hijackCut: true}
				r["accounts.spotify.com /status"] = spotRoute{body: `<html></html>`}
			},
			wantReason: "request_error", wantCat: "请求失败", wantOutcome: "network_error",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			routes := spotHealthyRoutes("US")
			tc.mutate(routes)
			env, closeFn := newSpotifyTestEnv(t, "US", routes)
			defer closeFn()
			ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
			defer cancel()
			got := detectSpotify(ctx, env)
			if got.Status != StatusError || got.Reason != tc.wantReason {
				t.Fatalf("got %+v want error %q", got, tc.wantReason)
			}
			if got.UncertainCategory() != tc.wantCat || got.Outcome() != tc.wantOutcome {
				t.Fatalf("cat=%q out=%q want %q/%q (%+v)", got.UncertainCategory(), got.Outcome(), tc.wantCat, tc.wantOutcome, got)
			}
			blob := got.Evidence
			if got.Err != nil {
				blob += " " + got.Err.Error()
			}
			for _, s := range []string{"sp_sentinel_cid", "sp_sentinel_continue"} {
				if strings.Contains(blob, s) {
					t.Fatalf("redirect query leaked: %q", blob)
				}
			}
			if tc.wantOutcome == "network_error" && !isTransientNetError(got.Err) {
				t.Fatalf("lost transient net error chain: %T %v", got.Err, got.Err)
			}
		})
	}
}

func TestSpotifyTimeoutResetAndParentCancel(t *testing.T) {
	t.Run("timeout", func(t *testing.T) {
		routes := spotHealthyRoutes("US")
		for k, rt := range routes {
			rt.delay = 2 * time.Second
			routes[k] = rt
		}
		env, closeFn := newSpotifyTestEnv(t, "US", routes)
		defer closeFn()
		ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
		defer cancel()
		got := detectSpotify(ctx, env)
		if got.Status != StatusError || got.Reason != "timeout" || got.UncertainCategory() != "超时" || got.Outcome() != "network_error" || !errors.Is(got.Err, context.DeadlineExceeded) {
			t.Fatalf("timeout misclassified: %+v cat=%q out=%q", got, got.UncertainCategory(), got.Outcome())
		}
	})
	t.Run("dial reset", func(t *testing.T) {
		tr := &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
			DialContext: func(context.Context, string, string) (net.Conn, error) {
				return nil, &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNRESET}
			},
		}
		defer tr.CloseIdleConnections()
		got := detectSpotify(context.Background(), &SharedEnv{LandingCountry: "US", BaseTransport: tr})
		if got.Status != StatusError || got.UncertainCategory() != "请求失败" || got.Outcome() != "network_error" || !isTransientNetError(got.Err) {
			t.Fatalf("reset misclassified: %+v cat=%q out=%q", got, got.UncertainCategory(), got.Outcome())
		}
	})
	t.Run("parent cancel", func(t *testing.T) {
		routes := spotHealthyRoutes("US")
		for k, rt := range routes {
			rt.delay = time.Second
			routes[k] = rt
		}
		env, closeFn := newSpotifyTestEnv(t, "US", routes)
		defer closeFn()
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		got := detectSpotify(ctx, env)
		if got.Outcome() != "skipped" || got.UncertainCategory() != "" {
			t.Fatalf("parent cancel became uncertain: %+v out=%q cat=%q", got, got.Outcome(), got.UncertainCategory())
		}
	})
}

func TestSpotifyReadOnlyContractAndAuxTiming(t *testing.T) {
	t.Run("only GET validate without identity or registration fields", func(t *testing.T) {
		var mu sync.Mutex
		var calls []string
		routes := spotHealthyRoutes("US")
		for k, rt := range routes {
			rt.onReq = func(r *http.Request) {
				mu.Lock()
				calls = append(calls, r.Method+" "+r.Host+r.URL.Path+"?"+r.URL.RawQuery)
				mu.Unlock()
				if r.Method != http.MethodGet {
					t.Errorf("non-GET request: %s %s", r.Method, r.URL.String())
				}
				if r.Host == "spclient.wg.spotify.com" {
					q := r.URL.Query()
					if q.Get("validate") != "1" || q.Get("key") == "" {
						t.Errorf("validate/key missing: %s", r.URL.RawQuery)
					}
					for _, banned := range []string{"email", "password", "birth_day", "birth_month", "birth_year", "displayname", "gender", "iagree", "identifier_token", "creation_flow"} {
						if _, ok := q[banned]; ok {
							t.Errorf("registration/enumeration field %q sent", banned)
						}
					}
					if r.Header.Get("X-Client-Id") == "" {
						t.Error("X-Client-Id missing")
					}
				}
			}
			routes[k] = rt
		}
		env, closeFn := newSpotifyTestEnv(t, "US", routes)
		defer closeFn()
		got := detectSpotify(context.Background(), env)
		if got.Status != StatusUnlocked || len(calls) < 4 {
			t.Fatalf("calls=%v got=%+v", calls, got)
		}
	})

	t.Run("not_launched does not wait on hung web", func(t *testing.T) {
		routes := spotHealthyRoutes("CN")
		routes["www.spotify.com /premium/"] = spotRoute{delay: 3 * time.Second}
		routes["spclient.wg.spotify.com /signup/public/v1/account/"] = spotRoute{body: `{"status":320,"country":"CN","is_country_launched":false}`}
		env, closeFn := newSpotifyTestEnv(t, "CN", routes)
		defer closeFn()
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		start := time.Now()
		got := detectSpotify(ctx, env)
		elapsed := time.Since(start)
		if got.Status != StatusLocked || got.Reason != "region_blocked" || elapsed >= time.Second {
			t.Fatalf("not_launched waited on hung web: %v %+v", elapsed, got)
		}
	})

	t.Run("accounts within grace corroborates fallback", func(t *testing.T) {
		routes := spotHealthyRoutes("DE")
		routes["spclient.wg.spotify.com /signup/public/v1/account/"] = spotRoute{status: 401, body: `{"error":"bad key"}`}
		acc := routes["accounts.spotify.com /status"]
		acc.delay = 250 * time.Millisecond
		routes["accounts.spotify.com /status"] = acc
		env, closeFn := newSpotifyTestEnv(t, "DE", routes)
		defer closeFn()
		got := detectSpotify(context.Background(), env)
		if got.Status != StatusUnlocked || got.Note != "注册未核实" || got.RegionSource != "spotify_web_market+accounts" {
			t.Fatalf("accounts grace not used: %+v", got)
		}
	})

	t.Run("hung accounts bounded by fast wait when api conclusive", func(t *testing.T) {
		routes := spotHealthyRoutes("DE")
		acc := routes["accounts.spotify.com /status"]
		acc.delay = 3 * time.Second
		routes["accounts.spotify.com /status"] = acc
		env, closeFn := newSpotifyTestEnv(t, "DE", routes)
		defer closeFn()
		start := time.Now()
		got := detectSpotify(context.Background(), env)
		elapsed := time.Since(start)
		if got.Status != StatusUnlocked || got.Region != "DE" || elapsed >= 1200*time.Millisecond {
			t.Fatalf("conclusive api waited too long on hung accounts: %v %+v", elapsed, got)
		}
	})
}

func TestSpotifyForeignRedirectOnAPIAndAccounts(t *testing.T) {
	routes := spotHealthyRoutes("US")
	routes["www.spotify.com /premium/"] = spotRoute{redirect: "https://foreign.example/premium"}
	routes["spclient.wg.spotify.com /signup/public/v1/account/"] = spotRoute{redirect: "https://foreign.example/api"}
	routes["accounts.spotify.com /status"] = spotRoute{redirect: "https://foreign.example/status"}
	routes["foreign.example /premium"] = spotRoute{body: spotPremHTML("US")}
	routes["foreign.example /api"] = spotRoute{body: `{"status":1,"country":"US","is_country_launched":true}`}
	routes["foreign.example /status"] = spotRoute{body: spotAccHTML("US")}
	env, closeFn := newSpotifyTestEnv(t, "US", routes)
	defer closeFn()
	got := detectSpotify(context.Background(), env)
	if got.Status != StatusError || got.Reason != "foreign_redirect" {
		t.Fatalf("foreign redirect accepted: %+v", got)
	}
}
