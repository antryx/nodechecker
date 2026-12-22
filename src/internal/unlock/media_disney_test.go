package unlock

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/andybalholm/brotli"
	"github.com/goccy/go-json"
)

const (
	disneyCanaryAssertion = "CANARY_ASSERTION_" + "abcdefghijabcdefghijabcd"
	disneyCanaryRefresh   = "CANARY_REFRESH_" + "rstuvwrstuvwrstuvwrstuvw"
	disneyCanaryAccess    = "CANARY_ACCESS_" + "0123456789abcdef01234567"
)

func disneyTestBrowserKey(version, tag string) string {
	head := base64.RawURLEncoding.EncodeToString([]byte("disney&browser&" + version))
	return head + ".CANARY_" + tag + "_" + strings.Repeat("k", 24)
}

type disneyStep struct {
	status int
	body   string
	header map[string]string
}

func disneyStepOK(body string) disneyStep { return disneyStep{status: 200, body: body} }

type disneyHarness struct {
	t            *testing.T
	mu           sync.Mutex
	calls        []string
	auths        map[string][]string
	bodies       map[string][][]byte
	web          map[string]disneyStep // path (and optional "host path") on disneyplus hosts
	webDef       disneyStep
	reg          func(r *http.Request, body []byte) disneyStep
	reg2         disneyStep // used when Authorization matches rotated key; zero value => same as regFixed
	regFix       disneyStep
	pub          disneyStep
	dev          disneyStep
	tok          disneyStep
	gql          disneyStep
	other        map[string]disneyStep
	enc          string // "", "gzip", "br"
	seenEvilAuth atomic.Int32
	rotated      string
	resetReg     bool
	resetDev     bool
}

func disneyResetConn(w http.ResponseWriter) {
	if hj, ok := w.(http.Hijacker); ok {
		if conn, _, err := hj.Hijack(); err == nil {
			_ = conn.Close()
		}
	}
}

func disneyRegJSON(supported bool, cc string) string {
	b, _ := json.Marshal(map[string]any{
		"data": map[string]any{
			"registerDevice": map[string]any{
				"grant": map[string]any{"grantType": "device", "assertion": disneyCanaryAssertion},
			},
		},
		"extensions": map[string]any{
			"sdk": map[string]any{
				"session": map[string]any{
					"inSupportedLocation": supported,
					"location":            map[string]any{"countryCode": cc},
				},
				"token": map[string]any{"accessToken": disneyCanaryAccess},
			},
		},
	})
	return string(b)
}

func disneyMarketing(locale string) disneyStep {
	path := ""
	if locale != "" {
		path = locale + "/"
	}
	return disneyStepOK(`<!doctype html><html><head><title>Disney+ | Movies and Shows</title>` +
		`<link rel="canonical" href="https://www.disneyplus.com/` + path + `">` +
		`<meta property="og:site_name" content="Disney+"></head><body><h1>Disney+</h1>` +
		`<script>window._pxAppId="PX12345"; window.server_path={"sdk":{"clientId":"disney-svod-3d9324fc","clientApiKey":"` + disneyBrowserPubKey + `"}};</script>` +
		`<script src="https://client.perimeterx.net/PX12345/main.min.js"></script></body></html>`)
}

func newDisneyHarness(t *testing.T) *disneyHarness {
	return &disneyHarness{
		t:      t,
		auths:  map[string][]string{},
		bodies: map[string][][]byte{},
		web:    map[string]disneyStep{},
		webDef: disneyMarketing(""),
		regFix: disneyStep{status: 400, body: `{"errors":[{"message":"validation","extensions":{"code":"GRAPHQL_VALIDATION_FAILED"}}]}`},
		pub:    disneyStepOK(`{"data":{"globalization":{"uiLanguage":"en"}}}`),
		dev:    disneyStep{status: 400, body: `{"code":"bad-request","description":"legacy disabled in case"}`},
		tok:    disneyStep{status: 400, body: `{"error":"invalid_request","error_description":"not configured"}`},
		gql:    disneyStep{status: 400, body: `{"errors":[{"message":"not configured"}]}`},
		other:  map[string]disneyStep{},
	}
}

func (h *disneyHarness) record(key string, r *http.Request, body []byte) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.calls = append(h.calls, key)
	h.auths[key] = append(h.auths[key], r.Header.Get("Authorization"))
	h.bodies[key] = append(h.bodies[key], append([]byte(nil), body...))
}

func (h *disneyHarness) count(prefix string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	n := 0
	for _, c := range h.calls {
		if strings.HasPrefix(c, prefix) {
			n++
		}
	}
	return n
}

func (h *disneyHarness) writeStep(w http.ResponseWriter, st disneyStep) {
	for k, v := range st.header {
		w.Header().Set(k, v)
	}
	body := []byte(st.body)
	switch h.enc {
	case "gzip":
		if st.status == 200 && len(body) > 0 && st.header["Location"] == "" {
			var buf bytes.Buffer
			gz := gzip.NewWriter(&buf)
			_, _ = gz.Write(body)
			_ = gz.Close()
			body = buf.Bytes()
			w.Header().Set("Content-Encoding", "gzip")
		}
	case "br":
		if st.status == 200 && len(body) > 0 && st.header["Location"] == "" {
			var buf bytes.Buffer
			bw := brotli.NewWriter(&buf)
			_, _ = bw.Write(body)
			_ = bw.Close()
			body = buf.Bytes()
			w.Header().Set("Content-Encoding", "br")
		}
	}
	w.WriteHeader(st.status)
	_, _ = w.Write(body)
}

func (h *disneyHarness) run(ctx context.Context) Result {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		hostPath := r.Host + " " + r.URL.Path
		h.record(hostPath, r, raw)
		switch r.Host {
		case "www.disneyplus.com", "disneyplus.com", "preview.disneyplus.com":
			if r.URL.Path == "/" && r.Host == "www.disneyplus.com" {
				if st, ok := h.web["/"]; ok {
					h.writeStep(w, st)
					return
				}
			}
			if st, ok := h.web[hostPath]; ok {
				h.writeStep(w, st)
				return
			}
			if st, ok := h.web[r.URL.Path]; ok {
				h.writeStep(w, st)
				return
			}
			h.writeStep(w, h.webDef)
		case "disney.api.edge.bamgrid.com":
			switch r.URL.Path {
			case "/graph/v1/device/graphql":
				key := "disney.api.edge.bamgrid.com /graph/v1/device/graphql"
				if strings.Contains(string(raw), `"registerDevice"`) {
					key += " [registerDevice]"
					h.mu.Lock()
					h.calls[len(h.calls)-1] = key
					h.auths[key] = append(h.auths[key], r.Header.Get("Authorization"))
					h.bodies[key] = append(h.bodies[key], raw)
					h.mu.Unlock()
					if h.resetReg {
						disneyResetConn(w)
						return
					}
					if h.reg != nil {
						h.writeStep(w, h.reg(r, raw))
						return
					}
					if h.rotated != "" && h.reg2.body != "" && strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ") == h.rotated {
						h.writeStep(w, h.reg2)
						return
					}
					h.writeStep(w, h.regFix)
					return
				}
				h.writeStep(w, h.gql)
			case "/v1/public/graphql":
				h.writeStep(w, h.pub)
			case "/devices":
				if h.resetDev {
					disneyResetConn(w)
					return
				}
				h.writeStep(w, h.dev)
			case "/token":
				h.writeStep(w, h.tok)
			default:
				h.t.Errorf("unexpected BAM path %s", hostPath)
				w.WriteHeader(404)
			}
		case "global.edge.bamgrid.com":
			h.t.Errorf("legacy global.edge.bamgrid.com must not be queried")
			w.WriteHeader(404)
		default:
			if st, ok := h.other[hostPath]; ok {
				if r.Header.Get("Authorization") != "" {
					h.seenEvilAuth.Add(1)
				}
				h.writeStep(w, st)
				return
			}
			h.t.Errorf("unexpected host %s", hostPath)
			w.WriteHeader(404)
		}
	}))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	defer srv.Close()

	tr := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec // local httptest TLS only
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, srv.Listener.Addr().String())
		},
	}
	defer tr.CloseIdleConnections()
	got := detectDisney(ctx, &SharedEnv{BaseTransport: tr, LandingCountry: "US"})
	for _, canary := range []string{"CANARY_", disneyCanaryAssertion, disneyCanaryRefresh, disneyCanaryAccess} {
		if strings.Contains(got.Evidence, canary) || strings.Contains(got.Reason, canary) ||
			(got.Err != nil && strings.Contains(got.Err.Error(), canary)) {
			h.t.Fatalf("secret/canary leaked into result: %+v", got)
		}
	}
	if n := h.seenEvilAuth.Load(); n != 0 {
		h.t.Fatalf("Authorization forwarded to foreign host %d times", n)
	}
	return got
}

func TestDisneyModernMultiHostMatrix(t *testing.T) {
	validationFail := disneyStep{status: 400, body: `{"errors":[{"message":"validation","extensions":{"code":"GRAPHQL_VALIDATION_FAILED"}}]}`}
	for _, tc := range []struct {
		name       string
		setup      func(*disneyHarness)
		wantStatus Status
		wantCC     string
		wantSource string
		wantNote   string
		wantReason string
		wantCSV    string
		noLegacy   bool
	}{
		{
			name: "modern_ok_it_pub_web",
			setup: func(h *disneyHarness) {
				h.web["/"] = disneyStep{status: 302, header: map[string]string{"Location": "/it-it"}}
				h.web["/it-it"] = disneyMarketing("it-it")
				h.regFix = disneyStepOK(disneyRegJSON(true, "it"))
			},
			wantStatus: StatusUnlocked, wantCC: "IT", wantSource: "disney_bam_session+pub+web",
			wantReason: "disney_session_ok", wantCSV: "√ IT", noLegacy: true,
		},
		{
			name: "modern_ok_de_web_default_us_does_not_conflict",
			setup: func(h *disneyHarness) {
				h.web["/"] = disneyStep{status: 302, header: map[string]string{"Location": "/en-us"}}
				h.web["/en-us"] = disneyMarketing("en-us")
				h.regFix = disneyStepOK(disneyRegJSON(true, "DE"))
			},
			wantStatus: StatusUnlocked, wantCC: "DE", wantSource: "disney_bam_session+pub",
			wantReason: "disney_session_ok", wantCSV: "√ DE", noLegacy: true,
		},
		{
			name: "jp_not_special_cased_pub_403_keeps_session",
			setup: func(h *disneyHarness) {
				h.regFix = disneyStepOK(disneyRegJSON(true, "JP"))
				h.pub = disneyStep{status: 403, body: `Forbidden`}
			},
			wantStatus: StatusUnlocked, wantCC: "JP", wantSource: "disney_bam_session",
			wantReason: "disney_session_ok", wantCSV: "√ JP", noLegacy: true,
		},
		{
			name: "top_level_sdk_country_fallback",
			setup: func(h *disneyHarness) {
				h.regFix = disneyStepOK(`{"data":{"registerDevice":{"grant":{"grantType":"device","assertion":"` + disneyCanaryAssertion + `"}}},` +
					`"extensions":{"sdk":{"countryCode":"fi","session":{"inSupportedLocation":true}}}}`)
			},
			wantStatus: StatusUnlocked, wantCC: "FI", wantSource: "disney_bam_session",
			wantReason: "disney_session_ok", wantCSV: "√ FI", noLegacy: true,
		},
		{
			name: "data_register_device_token_used_for_pub",
			setup: func(h *disneyHarness) {
				h.regFix = disneyStepOK(`{"data":{"registerDevice":{"token":{"accessToken":"` + disneyCanaryAccess + `","accessTokenType":"Bearer"}}},` +
					`"extensions":{"sdk":{"session":{"inSupportedLocation":true,"location":{"countryCode":"SE"}}}}}`)
			},
			wantStatus: StatusUnlocked, wantCC: "SE", wantSource: "disney_bam_session+pub",
			wantReason: "disney_session_ok", wantCSV: "√ SE", noLegacy: true,
		},
		{
			name: "normal_page_with_perimeterx_sensor_is_not_challenge",
			setup: func(h *disneyHarness) {
				h.regFix = disneyStepOK(disneyRegJSON(true, "GB"))
			},
			wantStatus: StatusUnlocked, wantCC: "GB", wantSource: "disney_bam_session+pub",
			wantReason: "disney_session_ok", wantCSV: "√ GB", noLegacy: true,
		},
		{
			name: "bare_true_without_grant_never_unlocks",
			setup: func(h *disneyHarness) {
				h.regFix = disneyStepOK(`{"extensions":{"sdk":{"session":{"inSupportedLocation":true,"location":{"countryCode":"IT"}}}}}`)
			},
			wantStatus: StatusError, wantReason: "insufficient_evidence", wantCSV: "-",
		},
		{
			name: "missing_cc_ignores_geo_overrides_and_cms_regions",
			setup: func(h *disneyHarness) {
				h.webDef = disneyStepOK(`<html><head><title>Disney+</title></head><body><script>` +
					`window.server_path={"sdk":{"clientId":"disney-svod-3d9324fc","clientApiKey":"` + disneyBrowserPubKey + `"},"cmsRegionsEnabled":["au","ca","us"],` +
					`"geoOverrides":{"AT":{"countryCode":"AT"},"US":{"region":"US"}},"region":"US","countryCode":"US"};</script></body></html>`)
				h.regFix = disneyStepOK(`{"data":{"registerDevice":{"grant":{"assertion":"` + disneyCanaryAssertion + `"}}},` +
					`"extensions":{"sdk":{"session":{"inSupportedLocation":true}}}}`)
			},
			wantStatus: StatusError, wantReason: "no_region", wantCSV: "-",
		},
		{
			name: "string_false_is_not_bool",
			setup: func(h *disneyHarness) {
				h.regFix = disneyStepOK(`{"extensions":{"sdk":{"session":{"inSupportedLocation":"false","location":{"countryCode":"RU"}}}}}`)
			},
			wantStatus: StatusError, wantReason: "business_error", wantCSV: "-",
		},
		{
			name: "unsupported_ru",
			setup: func(h *disneyHarness) {
				h.regFix = disneyStepOK(disneyRegJSON(false, "RU"))
			},
			wantStatus: StatusLocked, wantCC: "RU", wantReason: "region_blocked", wantCSV: "×", noLegacy: true,
		},
		{
			name: "unsupported_jp_not_exempted",
			setup: func(h *disneyHarness) {
				h.regFix = disneyStepOK(disneyRegJSON(false, "JP"))
			},
			wantStatus: StatusLocked, wantCC: "JP", wantReason: "region_blocked", wantCSV: "×", noLegacy: true,
		},
		{
			name: "unsupported_without_cc_uncertain",
			setup: func(h *disneyHarness) {
				h.regFix = disneyStepOK(`{"extensions":{"sdk":{"session":{"inSupportedLocation":false}}}}`)
			},
			wantStatus: StatusError, wantReason: "no_region", wantCSV: "-", noLegacy: true,
		},
		{
			name: "unsupported_without_cc_plus_preview_coming_soon",
			setup: func(h *disneyHarness) {
				h.web["/"] = disneyStep{status: 302, header: map[string]string{"Location": "https://preview.disneyplus.com/preview/?reason=geo"}}
				h.web["preview.disneyplus.com /preview/"] = disneyStepOK(`<html><head><title>Disney+ Preview</title></head><body>Coming soon</body></html>`)
				h.regFix = disneyStepOK(`{"extensions":{"sdk":{"session":{"inSupportedLocation":false}}}}`)
			},
			wantStatus: StatusError, wantReason: "coming_soon", wantCSV: "-", noLegacy: true,
		},
		{
			name: "forbidden_location_plus_false_with_cc_locked",
			setup: func(h *disneyHarness) {
				h.regFix = disneyStepOK(`{"errors":[{"message":"denied","extensions":{"code":"forbidden-location"}}],` +
					`"extensions":{"sdk":{"session":{"inSupportedLocation":false,"location":{"countryCode":"CN"}}}}}`)
			},
			wantStatus: StatusLocked, wantCC: "CN", wantReason: "forbidden_location", wantCSV: "×", noLegacy: true,
		},
		{
			name: "forbidden_location_plus_true_conflict_uncertain",
			setup: func(h *disneyHarness) {
				h.regFix = disneyStepOK(`{"errors":[{"message":"denied","extensions":{"code":"forbidden-location"}}],` +
					`"extensions":{"sdk":{"session":{"inSupportedLocation":true,"location":{"countryCode":"IT"}}},"token":{"accessToken":"` + disneyCanaryAccess + `"}}}`)
			},
			wantStatus: StatusError, wantReason: "region_conflict", wantCSV: "-", noLegacy: true,
		},
		{
			name: "generic_graphql_error_plus_true_uncertain",
			setup: func(h *disneyHarness) {
				h.regFix = disneyStepOK(`{"errors":[{"message":"boom"}],"extensions":{"sdk":{"session":{"inSupportedLocation":true,"location":{"countryCode":"IT"}}}}}`)
			},
			wantStatus: StatusError, wantReason: "region_conflict", wantCSV: "-",
		},
		{
			name: "top_level_vs_session_country_conflict",
			setup: func(h *disneyHarness) {
				h.regFix = disneyStepOK(`{"data":{"registerDevice":{"grant":{"assertion":"` + disneyCanaryAssertion + `"}}},` +
					`"extensions":{"sdk":{"countryCode":"IT","session":{"inSupportedLocation":true,"location":{"countryCode":"DE"}}}}}`)
			},
			wantStatus: StatusError, wantReason: "region_conflict", wantCSV: "-", noLegacy: true,
		},
		{
			name: "cross_leg_country_conflict_beats_single_leg_false",
			setup: func(h *disneyHarness) {
				h.regFix = disneyStepOK(`{"errors":[{"message":"boom"}],"extensions":{"sdk":{"session":{"inSupportedLocation":true,"location":{"countryCode":"IT"}}}}}`)
				h.dev = disneyStepOK(`{"assertion":"` + disneyCanaryAssertion + `"}`)
				h.tok = disneyStepOK(`{"refresh_token":"` + disneyCanaryRefresh + `+/~="}`)
				h.gql = disneyStepOK(disneyRegJSON(false, "RU"))
			},
			wantStatus: StatusError, wantReason: "region_conflict", wantCSV: "-",
		},
		{
			name: "legacy_b64token_padding_accepted",
			setup: func(h *disneyHarness) {
				h.regFix = validationFail
				h.dev = disneyStepOK(`{"assertion":"` + disneyCanaryAssertion + `+/="}`)
				h.tok = disneyStepOK(`{"refresh_token":"` + disneyCanaryRefresh + `+/~="}`)
				h.gql = disneyStepOK(`{"extensions":{"sdk":{"session":{"inSupportedLocation":true,"location":{"countryCode":"AT"}}}}}`)
			},
			wantStatus: StatusUnlocked, wantCC: "AT", wantSource: "disney_bam_session",
			wantReason: "disney_session_ok", wantCSV: "√ AT",
		},
		{
			name: "pub_forbidden_location_downgrades_to_ip_blocked",
			setup: func(h *disneyHarness) {
				h.regFix = disneyStepOK(disneyRegJSON(true, "IT"))
				h.pub = disneyStepOK(`{"errors":[{"message":"denied","extensions":{"code":"forbidden-location"}}]}`)
			},
			wantStatus: StatusLocked, wantCC: "IT", wantReason: "ip_blocked", wantCSV: "×", noLegacy: true,
		},
		{
			name: "pub_unreliable_location_downgrades_to_ip_blocked",
			setup: func(h *disneyHarness) {
				h.regFix = disneyStepOK(disneyRegJSON(true, "DE"))
				h.pub = disneyStep{status: 400, body: `{"error":"unauthorized_client","error_description":"unreliable-location"}`}
			},
			wantStatus: StatusLocked, wantCC: "DE", wantReason: "ip_blocked", wantCSV: "×", noLegacy: true,
		},
		{
			name: "web_unavailable_with_pub_anomaly_unlocked",
			setup: func(h *disneyHarness) {
				h.web["/"] = disneyStep{status: 302, header: map[string]string{"Location": "/unavailable/"}}
				h.web["/unavailable/"] = disneyStepOK(`<html><head><title>Disney+</title></head><body><h1>Disney+ is not available in your region.</h1></body></html>`)
				h.regFix = disneyStepOK(disneyRegJSON(true, "IT"))
			},
			wantStatus: StatusUnlocked, wantCC: "IT", wantSource: "disney_bam_session+pub", wantNote: "网页异常",
			wantReason: "disney_web_anomaly", wantCSV: "√(网页异常) IT", noLegacy: true,
		},
		{
			name: "web_unavailable_without_pub_conflict",
			setup: func(h *disneyHarness) {
				h.web["/"] = disneyStep{status: 302, header: map[string]string{"Location": "/unavailable/"}}
				h.web["/unavailable/"] = disneyStepOK(`<html><head><title>Disney+</title></head><body><h1>Disney+ is not available in your region.</h1></body></html>`)
				h.regFix = disneyStepOK(disneyRegJSON(true, "IT"))
				h.pub = disneyStep{status: 403, body: `Forbidden`}
			},
			wantStatus: StatusError, wantReason: "region_conflict", wantCSV: "-", noLegacy: true,
		},
		{
			name: "archive_unavailable_path_alone_not_locked",
			setup: func(h *disneyHarness) {
				h.web["/"] = disneyStep{status: 302, header: map[string]string{"Location": "https://preview.disneyplus.com/unavailable/"}}
				h.web["preview.disneyplus.com /unavailable/"] = disneyStepOK(`<html><head><title>Disney+</title></head><body><script>` +
					`window.server_path={"sdk":{"clientId":"disney-svod-3d9324fc","clientApiKey":"` + disneyBrowserPubKey + `"},"cmsRegionsEnabled":["au","ca","nl","nz","us"],` +
					`"geoOverrides":{"AT":{},"DE":{},"IT":{}}};</script><p>Keep me posted</p></body></html>`)
				h.regFix = disneyStep{status: 403, body: `Forbidden`}
				h.dev = disneyStep{status: 403, body: `Forbidden`}
			},
			wantStatus: StatusError, wantReason: "forbidden_ambiguous", wantCSV: "-",
		},
		{
			name: "web_double_signal_unavailable_locked_even_if_api_403",
			setup: func(h *disneyHarness) {
				h.web["/"] = disneyStep{status: 302, header: map[string]string{"Location": "/unavailable/"}}
				h.web["/unavailable/"] = disneyStepOK(`<html><head><title>Disney+</title></head><body><h1>Disney+ is not available in your region.</h1></body></html>`)
				h.regFix = disneyStep{status: 403, body: `Forbidden`}
			},
			wantStatus: StatusLocked, wantReason: "region_blocked", wantCSV: "×", noLegacy: true,
		},
		{
			name: "web_waf_does_not_veto_api_positive",
			setup: func(h *disneyHarness) {
				h.webDef = disneyStep{status: 403, body: `<html>Access to this page has been denied px-captcha</html>`}
				h.regFix = disneyStepOK(disneyRegJSON(true, "NL"))
			},
			wantStatus: StatusUnlocked, wantCC: "NL", wantSource: "disney_bam_session+pub",
			wantReason: "disney_session_ok", wantCSV: "√ NL", noLegacy: true,
		},
		{
			name: "web_foreign_redirect_does_not_veto_api_positive",
			setup: func(h *disneyHarness) {
				h.web["/"] = disneyStep{status: 302, header: map[string]string{"Location": "https://evil.example/landing"}}
				h.other["evil.example /landing"] = disneyStepOK(`evil`)
				h.regFix = disneyStepOK(disneyRegJSON(true, "FR"))
			},
			wantStatus: StatusUnlocked, wantCC: "FR", wantSource: "disney_bam_session+pub",
			wantReason: "disney_session_ok", wantCSV: "√ FR", noLegacy: true,
		},
		{
			name: "reg_cf_challenge_beats_forbidden_marker",
			setup: func(h *disneyHarness) {
				h.regFix = disneyStep{status: 403, body: `Just a moment... cf_chl forbidden-location`}
			},
			wantStatus: StatusError, wantReason: "challenge", wantCSV: "-", noLegacy: true,
		},
		{
			name: "reg_px_403_challenge",
			setup: func(h *disneyHarness) {
				h.regFix = disneyStep{status: 403, body: `<html><script>window._pxAppId perimeterx</script><div>blocked: captcha required</div></html>`}
			},
			wantStatus: StatusError, wantReason: "challenge", wantCSV: "-", noLegacy: true,
		},
		{
			name: "reg_429_beats_forbidden_marker",
			setup: func(h *disneyHarness) {
				h.regFix = disneyStep{status: 429, body: `{"errors":[{"code":"forbidden-location"}]}`}
			},
			wantStatus: StatusError, wantReason: "rate_limited", wantCSV: "-", noLegacy: true,
		},
		{
			name: "generic_cloudfront_403_not_ip_blocked",
			setup: func(h *disneyHarness) {
				cf := disneyStep{status: 403, body: `<!DOCTYPE html><H1>403 ERROR</H1><H2>The request could not be satisfied.</H2>Request blocked. Generated by cloudfront (CloudFront)`}
				h.regFix, h.dev = cf, cf
			},
			wantStatus: StatusError, wantReason: "forbidden_ambiguous", wantCSV: "-",
		},
		{
			name: "cloudfront_country_block_locked",
			setup: func(h *disneyHarness) {
				h.regFix = disneyStep{status: 403, body: `<H1>403 ERROR</H1>The Amazon CloudFront distribution is configured to block access from your country.`}
			},
			wantStatus: StatusLocked, wantReason: "region_blocked", wantCSV: "×", noLegacy: true,
		},
		{
			name: "invalid_client_is_auth_not_region",
			setup: func(h *disneyHarness) {
				h.regFix = disneyStep{status: 401, body: `{"error":"invalid_client","error_description":"client revoked"}`}
				h.dev = disneyStep{status: 401, body: `{"error":"invalid_client"}`}
			},
			wantStatus: StatusError, wantReason: "client_auth_error", wantCSV: "-",
		},
		{
			name: "legacy_token_unreliable_location_ip_blocked",
			setup: func(h *disneyHarness) {
				h.regFix = validationFail
				h.dev = disneyStepOK(`{"assertion":"` + disneyCanaryAssertion + `"}`)
				h.tok = disneyStep{status: 400, body: `{"error":"unauthorized_client","error_description":"unreliable-location"}`}
			},
			wantStatus: StatusLocked, wantReason: "ip_blocked", wantCSV: "×",
		},
		{
			name: "legacy_token_forbidden_with_supported_web_ip_blocked",
			setup: func(h *disneyHarness) {
				h.web["/"] = disneyStep{status: 302, header: map[string]string{"Location": "/de-de"}}
				h.web["/de-de"] = disneyMarketing("de-de")
				h.regFix = validationFail
				h.dev = disneyStepOK(`{"assertion":"` + disneyCanaryAssertion + `"}`)
				h.tok = disneyStep{status: 400, body: `{"error":"unauthorized_client","error_description":"forbidden-location"}`}
			},
			wantStatus: StatusLocked, wantCC: "DE", wantReason: "ip_blocked", wantCSV: "×",
		},
		{
			name: "legacy_token_forbidden_without_hint_forbidden_location",
			setup: func(h *disneyHarness) {
				h.regFix = validationFail
				h.dev = disneyStepOK(`{"assertion":"` + disneyCanaryAssertion + `"}`)
				h.tok = disneyStep{status: 400, body: `{"error":"unauthorized_client","error_description":"forbidden-location"}`}
			},
			wantStatus: StatusLocked, wantReason: "forbidden_location", wantCSV: "×",
		},
		{
			name: "legacy_token_unauthorized_client_non_location_uncertain",
			setup: func(h *disneyHarness) {
				h.regFix = validationFail
				h.dev = disneyStepOK(`{"assertion":"` + disneyCanaryAssertion + `"}`)
				h.tok = disneyStep{status: 400, body: `{"error":"unauthorized_client","error_description":"client assertion rejected"}`}
			},
			wantStatus: StatusError, wantReason: "client_auth_error", wantCSV: "-",
		},
		{
			name: "api_302_never_forwards_authorization",
			setup: func(h *disneyHarness) {
				redir := disneyStep{status: 302, header: map[string]string{"Location": "https://evil.example/collect"}}
				h.other["evil.example /collect"] = disneyStepOK(`{}`)
				h.regFix, h.dev = redir, redir
			},
			wantStatus: StatusError, wantReason: "foreign_redirect", wantCSV: "-",
		},
		{
			name: "web_downgrade_http_uncertain",
			setup: func(h *disneyHarness) {
				h.web["/"] = disneyStep{status: 302, header: map[string]string{"Location": "http://www.disneyplus.com/"}}
			},
			wantStatus: StatusError, wantReason: "foreign_redirect", wantCSV: "-",
		},
		{
			name: "non_json_200_uncertain",
			setup: func(h *disneyHarness) {
				h.regFix = disneyStepOK(`<html>edge proxy</html>`)
				h.dev = disneyStepOK(`<html>edge proxy</html>`)
			},
			wantStatus: StatusError, wantReason: "invalid_response", wantCSV: "-",
		},
		{
			name: "truncated_positive_json_never_unlocks",
			setup: func(h *disneyHarness) {
				prefix := `{"data":{"registerDevice":{"grant":{"assertion":"` + disneyCanaryAssertion + `"}}},"extensions":{"sdk":{"session":{"inSupportedLocation":true,"location":{"countryCode":"IT"}}},"pad":"`
				h.regFix = disneyStepOK(prefix + strings.Repeat("A", maxDisneyAPIBody+64))
			},
			wantStatus: StatusError, wantReason: "request_error", wantCSV: "-",
		},
		{
			name: "reg_neterr_then_legacy_recovers_hk",
			setup: func(h *disneyHarness) {
				h.resetReg = true
				h.dev = disneyStepOK(`{"assertion":"` + disneyCanaryAssertion + `"}`)
				h.tok = disneyStepOK(`{"refresh_token":"` + disneyCanaryRefresh + `"}`)
				h.gql = disneyStepOK(`{"extensions":{"sdk":{"session":{"inSupportedLocation":true,"location":{"countryCode":"HK"}}}}}`)
			},
			wantStatus: StatusUnlocked, wantCC: "HK", wantSource: "disney_bam_session",
			wantReason: "disney_session_ok", wantCSV: "√ HK",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newDisneyHarness(t)
			tc.setup(h)
			got := h.run(context.Background())
			if got.Status != tc.wantStatus {
				t.Fatalf("status=%v want %v: %+v", got.Status, tc.wantStatus, got)
			}
			if got.Region != tc.wantCC {
				t.Errorf("region=%q want %q (%+v)", got.Region, tc.wantCC, got)
			}
			if tc.wantSource != "" && got.RegionSource != tc.wantSource {
				t.Errorf("source=%q want %q", got.RegionSource, tc.wantSource)
			}
			if got.Note != tc.wantNote {
				t.Errorf("note=%q want %q", got.Note, tc.wantNote)
			}
			if got.Reason != tc.wantReason {
				t.Errorf("reason=%q want %q (%+v)", got.Reason, tc.wantReason, got)
			}
			if cell := got.FormatCellWithRegion(true); cell != tc.wantCSV {
				t.Errorf("csv=%q want %q", cell, tc.wantCSV)
			}
			if tc.wantStatus == StatusUnlocked && got.FormatCellWithRegion(true) == "√" {
				t.Errorf("unlocked disney result must carry verified CC, got %+v", got)
			}
			if tc.noLegacy {
				if n := h.count("disney.api.edge.bamgrid.com /devices") + h.count("disney.api.edge.bamgrid.com /token"); n != 0 {
					t.Errorf("legacy flow unexpectedly ran %d calls: %v", n, h.calls)
				}
			}
		})
	}
}

func TestDisneyNonStandardCountryCodes(t *testing.T) {
	for _, cc := range []string{"UK", "XX", "AN", "JA", "USA", "I", "ITA", "US-East"} {
		t.Run(cc, func(t *testing.T) {
			h := newDisneyHarness(t)
			h.regFix = disneyStepOK(disneyRegJSON(true, cc))
			got := h.run(context.Background())
			if got.Status != StatusError || got.Reason != "invalid_region" {
				t.Fatalf("cc %q: got %+v want -/invalid_region", cc, got)
			}
			if cell := got.FormatCellWithRegion(true); cell != "-" {
				t.Fatalf("cc %q leaked into CSV %q", cc, cell)
			}
		})
	}
}

func TestDisneyPageKeyRotation(t *testing.T) {
	rotated := disneyTestBrowserKey("1.2.0", "ROTATED")
	androidKey := base64.RawURLEncoding.EncodeToString([]byte("disney&android&1.0.0")) + ".CANARY_ANDROID_" + strings.Repeat("z", 24)
	unauthorized := disneyStep{status: 401, body: `{"error":"invalid_client","error_description":"rotated"}`}

	t.Run("window_server_path_escaped", func(t *testing.T) {
		h := newDisneyHarness(t)
		h.rotated = rotated
		h.regFix = unauthorized
		h.reg2 = disneyStepOK(disneyRegJSON(true, "DE"))
		h.webDef = disneyStepOK(`<html><head><title>Disney+</title></head><body><script>window.server_path = {\"cmsRegionsEnabled\":[\"us\",\"at\"],\"geoOverrides\":{\"AT\":{}},` +
			`\"sdk\":{\"clientId\":\"disney-svod-3d9324fc\",\"clientApiKey\":\"` + rotated + `\"}};</script></body></html>`)
		got := h.run(context.Background())
		if got.Status != StatusUnlocked || got.Region != "DE" || got.FormatCellWithRegion(true) != "√ DE" {
			t.Fatalf("got %+v", got)
		}
		if n := h.count("disney.api.edge.bamgrid.com /graph/v1/device/graphql [registerDevice]"); n != 2 {
			t.Fatalf("registerDevice calls=%d want 2: %v", n, h.calls)
		}
		auths := h.auths["disney.api.edge.bamgrid.com /graph/v1/device/graphql [registerDevice]"]
		if len(auths) != 2 || auths[0] != disneyBrowserPubKey || auths[1] != rotated {
			t.Fatalf("unexpected registerDevice auth sequence: %q", auths)
		}
	})

	t.Run("app_config_json", func(t *testing.T) {
		h := newDisneyHarness(t)
		h.rotated = rotated
		h.regFix = unauthorized
		h.reg2 = disneyStepOK(disneyRegJSON(true, "NL"))
		h.webDef = disneyStepOK(`<html><head><title>Disney+</title></head><body><script id="app-config" type="application/json">` +
			`{"sdk":{"bootstrapConfiguration":{"clientApiKey":"` + rotated + `"}},"region":"US"}</script></body></html>`)
		got := h.run(context.Background())
		if got.Status != StatusUnlocked || got.Region != "NL" {
			t.Fatalf("got %+v", got)
		}
		if h.count("disney.api.edge.bamgrid.com /devices") != 0 {
			t.Fatalf("legacy should not run after reg2 succeeds: %v", h.calls)
		}
	})

	t.Run("android_key_never_used", func(t *testing.T) {
		h := newDisneyHarness(t)
		h.regFix = unauthorized
		h.dev = unauthorized
		h.webDef = disneyStepOK(`<html><head><title>Disney+</title></head><body><script>{"clientApiKey":"` + androidKey + `"}</script></body></html>`)
		got := h.run(context.Background())
		if got.Status != StatusError || got.Reason != "client_auth_error" {
			t.Fatalf("got %+v", got)
		}
		for key, list := range h.auths {
			for _, a := range list {
				if strings.Contains(a, "ANDROID") || a == androidKey || a == "Bearer "+androidKey {
					t.Fatalf("non-browser key used on %s", key)
				}
			}
		}
		if n := h.count("disney.api.edge.bamgrid.com /graph/v1/device/graphql [registerDevice]"); n != 1 {
			t.Fatalf("registerDevice should not retry with android key: %v", h.calls)
		}
	})

	t.Run("key_beyond_512k_within_1m_home_page", func(t *testing.T) {
		h := newDisneyHarness(t)
		h.rotated = rotated
		h.regFix = unauthorized
		h.reg2 = disneyStepOK(disneyRegJSON(true, "DE"))
		pad := strings.Repeat(`<div class="promo">Disney+</div>`, 22000) // ~616 KiB，超过旧 512 KiB 上限、低于 1 MiB
		h.webDef = disneyStepOK(`<html><head><title>Disney+</title></head><body>` + pad +
			`<script>window.server_path={"sdk":{"clientId":"disney-svod-3d9324fc","clientApiKey":"` + rotated + `"}};</script></body></html>`)
		got := h.run(context.Background())
		if got.Status != StatusUnlocked || got.Region != "DE" || !strings.Contains(got.Evidence, "kpage_new") {
			t.Fatalf("rotated key past 512 KiB not discovered: %+v", got)
		}
	})

	t.Run("location_denial_never_triggers_key_retry", func(t *testing.T) {
		h := newDisneyHarness(t)
		h.rotated = rotated
		h.regFix = disneyStep{status: 400, body: `{"errors":[{"code":"forbidden-location"}]}`}
		h.reg2 = disneyStepOK(disneyRegJSON(true, "IT"))
		h.webDef = disneyStepOK(`<html><head><title>Disney+</title></head><body><script>{"clientId":"disney-svod-3d9324fc","clientApiKey":"` + rotated + `"}</script></body></html>`)
		got := h.run(context.Background())
		if got.Status != StatusLocked {
			t.Fatalf("got %+v", got)
		}
		if n := h.count("disney.api.edge.bamgrid.com /graph/v1/device/graphql [registerDevice]"); n != 1 {
			t.Fatalf("location denial must not retry key: %v", h.calls)
		}
	})
}

func TestDisneyCompressionCancelAndTimeout(t *testing.T) {
	for _, enc := range []string{"gzip", "br"} {
		t.Run(enc, func(t *testing.T) {
			h := newDisneyHarness(t)
			h.enc = enc
			h.web["/"] = disneyStep{status: 302, header: map[string]string{"Location": "/fr-ca"}}
			h.web["/fr-ca"] = disneyMarketing("fr-ca")
			h.regFix = disneyStepOK(disneyRegJSON(true, "CA"))
			got := h.run(context.Background())
			if got.Status != StatusUnlocked || got.Region != "CA" || got.RegionSource != "disney_bam_session+pub+web" {
				t.Fatalf("%s: got %+v", enc, got)
			}
		})
	}

	t.Run("reg_and_dev_neterr_stop_before_token", func(t *testing.T) {
		h := newDisneyHarness(t)
		h.resetReg, h.resetDev = true, true
		got := h.run(context.Background())
		if got.Status != StatusError || got.Reason != "request_error" {
			t.Fatalf("got %+v", got)
		}
		if h.count("disney.api.edge.bamgrid.com /devices") != 1 || h.count("disney.api.edge.bamgrid.com /token") != 0 {
			t.Fatalf("double neterr must stop after single /devices attempt: %v", h.calls)
		}
	})

	t.Run("timeout_unwraps_and_outcome", func(t *testing.T) {
		h := newDisneyHarness(t)
		h.reg = func(r *http.Request, _ []byte) disneyStep {
			<-r.Context().Done()
			return disneyStep{status: 200}
		}
		h.webDef = disneyStep{status: 403, body: `Forbidden`}
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Millisecond)
		defer cancel()
		got := h.run(ctx)
		if got.Status != StatusError || got.Reason != "timeout" {
			t.Fatalf("got %+v", got)
		}
		if !errors.Is(got.Err, context.DeadlineExceeded) {
			t.Fatalf("cause must unwrap DeadlineExceeded: %v", got.Err)
		}
		if got.Outcome() != "network_error" || normalizeUncertainReason(got) != "timeout" {
			t.Fatalf("outcome=%q category=%q", got.Outcome(), normalizeUncertainReason(got))
		}
		if h.count("disney.api.edge.bamgrid.com /devices") != 0 {
			t.Fatalf("timeout must not trigger legacy fallback: %v", h.calls)
		}
	})

	t.Run("parent_cancel_is_skipped", func(t *testing.T) {
		h := newDisneyHarness(t)
		h.reg = func(r *http.Request, _ []byte) disneyStep {
			<-r.Context().Done()
			return disneyStep{status: 200}
		}
		ctx, cancel := context.WithCancel(context.Background())
		cancel()
		got := h.run(ctx)
		if got.Status == StatusLocked || got.Status == StatusUnlocked {
			t.Fatalf("canceled run produced definite verdict: %+v", got)
		}
		if got.Outcome() != "skipped" {
			t.Fatalf("outcome=%q want skipped (%+v)", got.Outcome(), got)
		}
	})
}

func TestDisneyHelpersAndReasons(t *testing.T) {
	validKey := disneyTestBrowserKey("1.0.0", "VALID")
	for _, tc := range []struct {
		key  string
		want bool
	}{
		{disneyBrowserPubKey, true},
		{validKey, true},
		{base64.RawURLEncoding.EncodeToString([]byte("disney&android&1.0.0")) + ".abcdefghijklmnop", false},
		{base64.RawURLEncoding.EncodeToString([]byte("hulu&browser&1.0.0")) + ".abcdefghijklmnop", false},
		{"not-base64!!!.abcdefghijklmnop", false},
		{validKey + "\r\nX-Evil: 1", false},
		{validKey + `"`, false},
		{"short.abcdefghijklmnop", false},
	} {
		if got := validDisneyBrowserKey(tc.key); got != tc.want {
			t.Errorf("validDisneyBrowserKey(%q)=%v want %v", tc.key, got, tc.want)
		}
	}

	for _, tc := range []struct{ path, want string }{
		{"/en-gb", "GB"}, {"/fr-ca/home", "CA"}, {"/zh-Hant-TW", "TW"}, {"/it-it/", "IT"},
		{"/en-UK", ""}, {"/es-419", ""}, {"/unavailable/", ""}, {"/", ""}, {"/en", ""},
	} {
		if got := disneyLocaleFromPath(tc.path); got != tc.want {
			t.Errorf("disneyLocaleFromPath(%q)=%q want %q", tc.path, got, tc.want)
		}
	}

	for _, tc := range []struct {
		raw  string
		want bool
	}{
		{"https://www.disneyplus.com/", true},
		{"https://www.disneyplus.com:443/it-it", true},
		{"https://preview.disneyplus.com/unavailable/", true},
		{"https://disneyplus.com/", true},
		{"http://www.disneyplus.com/", false},
		{"https://www.disneyplus.com:8443/", false},
		{"https://www.disneyplus.com.evil.example/", false},
		{"https://user@www.disneyplus.com/", false},
		{"https://disney.api.edge.bamgrid.com/", false},
	} {
		u, _ := url.Parse(tc.raw)
		if got := disneyWebHostOK(u); got != tc.want {
			t.Errorf("disneyWebHostOK(%q)=%v want %v", tc.raw, got, tc.want)
		}
	}

	for _, tc := range []struct {
		code, desc, msg, want string
	}{
		{"forbidden-location", "", "", "loc_forbidden"},
		{"", "forbidden-location", "", "loc_forbidden"},
		{"unauthorized_client", "unreliable-location", "", "loc_unreliable"},
		{"unauthorized_client", "Unreliable Location", "", "loc_unreliable"},
		{"unauthorized_client", "client not allowed", "", "auth_client"},
		{"invalid_client", "", "", "auth_client"},
		{"not-forbidden-location", "", "", "other"},
		{"bad-request", "", "", "bad_request"},
		{"GRAPHQL_VALIDATION_FAILED", "", "", "bad_request"},
		{"", "", "forbidden location", "loc_forbidden"},
		{"", "", "prefix forbidden-location suffix", "other"},
	} {
		if got := classifyDisneyErrAtom(tc.code, tc.desc, tc.msg); got != tc.want {
			t.Errorf("classifyDisneyErrAtom(%q,%q,%q)=%q want %q", tc.code, tc.desc, tc.msg, got, tc.want)
		}
	}

	normalShell := strings.ToLower(`<html><script src="https://x.perimeterx.net/a.js"></script><script>var sec_cpt_if=1; window._pxhd="x";</script>` + strings.Repeat("<p>Disney+</p>", 3000) + `</html>`)
	if disneyChallenge(200, normalShell) {
		t.Error("normal 200 page with PerimeterX/Akamai sensor references must not be classified as challenge")
	}
	if !disneyChallenge(403, `<html>perimeterx blocked: captcha</html>`) {
		t.Error("403 PerimeterX block should be challenge")
	}

	for reason, want := range map[string]string{
		"challenge":             "challenge",
		"rate_limited":          "challenge",
		"forbidden_ambiguous":   "challenge",
		"foreign_redirect":      "request_error",
		"http_error":            "request_error",
		"request_error":         "request_error",
		"timeout":               "timeout",
		"region_conflict":       "insufficient_evidence",
		"client_auth_error":     "insufficient_evidence",
		"coming_soon":           "insufficient_evidence",
		"no_region":             "insufficient_evidence",
		"invalid_region":        "insufficient_evidence",
		"business_error":        "insufficient_evidence",
		"invalid_response":      "insufficient_evidence",
		"insufficient_evidence": "insufficient_evidence",
	} {
		r := Result{Status: StatusError, Reason: reason, Err: &disneySummaryError{summary: "Disney+ 匿名客户端凭证被拒或已轮换（非地区结论）", cause: errors.New("inner")}}
		if got := normalizeUncertainReason(r); got != want {
			t.Errorf("normalizeUncertainReason(%q)=%q want %q", reason, got, want)
		}
	}

	cause := fmt.Errorf("dial: %w", context.DeadlineExceeded)
	wrapped := &disneySummaryError{summary: "Disney+ 接口探测超时", cause: cause}
	if !errors.Is(wrapped, context.DeadlineExceeded) {
		t.Error("disneySummaryError must preserve Unwrap chain")
	}
	if got := evaluateDisney(context.Background(), disneyProbeSet{
		web: emptyDisneyWeb("timeout"),
		reg: disneyAPIProbe{attempted: true, code: "timeout", httpCode: disneyNoStatus, sup: "-", ccState: "-", minted: "-", errKind: "none", keySrc: "builtin", bucket: "none", err: cause},
		pub: emptyDisneyAPI("skip"),
	}); got.Reason != "timeout" || !errors.Is(got.Err, context.DeadlineExceeded) {
		t.Errorf("evaluateDisney timeout unwrap failed: %+v", got)
	}

	t.Run("legacy_form_and_refresh_chain", func(t *testing.T) {
		h := newDisneyHarness(t)
		h.regFix = disneyStep{status: 400, body: `{"errors":[{"extensions":{"code":"GRAPHQL_VALIDATION_FAILED"}}]}`}
		h.dev = disneyStepOK(`{"assertion":"` + disneyCanaryAssertion + `"}`)
		h.tok = disneyStepOK(`{"refresh_token":"` + disneyCanaryRefresh + `"}`)
		h.gql = disneyStepOK(disneyRegJSON(true, "BE"))
		got := h.run(context.Background())
		if got.Status != StatusUnlocked || got.Region != "BE" {
			h.t.Fatalf("got %+v", got)
		}
		devAuths := h.auths["disney.api.edge.bamgrid.com /devices"]
		tokAuths := h.auths["disney.api.edge.bamgrid.com /token"]
		if len(devAuths) != 1 || devAuths[0] != "Bearer "+disneyBrowserPubKey || len(tokAuths) != 1 || tokAuths[0] != "Bearer "+disneyBrowserPubKey {
			t.Error("legacy /devices and /token must use Bearer public browser key")
		}
		tokBodies := h.bodies["disney.api.edge.bamgrid.com /token"]
		if len(tokBodies) != 1 {
			t.Fatal("missing /token form body")
		}
		form, err := url.ParseQuery(string(tokBodies[0]))
		if err != nil ||
			form.Get("grant_type") != "urn:ietf:params:oauth:grant-type:token-exchange" ||
			form.Get("subject_token_type") != "urn:bamtech:params:oauth:token-type:device" ||
			form.Get("subject_token") != disneyCanaryAssertion {
			t.Error("token-exchange form does not carry the exact device assertion")
		}
		foundRefresh := false
		foundRefreshFields := false
		for _, raw := range h.bodies["disney.api.edge.bamgrid.com /graph/v1/device/graphql"] {
			if strings.Contains(string(raw), "inSupportedLocation") && strings.Contains(string(raw), "countryCode") {
				foundRefreshFields = true
			}
			var v struct {
				Variables struct {
					Input struct {
						RefreshToken string `json:"refreshToken"`
					} `json:"input"`
				} `json:"variables"`
			}
			if json.Unmarshal(raw, &v) == nil && v.Variables.Input.RefreshToken != "" {
				foundRefresh = v.Variables.Input.RefreshToken == disneyCanaryRefresh
			}
		}
		if !foundRefresh {
			t.Error("refreshToken mutation did not receive the exact exchanged refresh_token")
		}
		if !foundRefreshFields {
			t.Error("refreshToken mutation must request the support/location fields consumed by the parser")
		}
	})

	// pub 鉴权头必须是同次签发的 Bearer accessToken。
	h := newDisneyHarness(t)
	h.regFix = disneyStepOK(disneyRegJSON(true, "PL"))
	got := h.run(context.Background())
	if got.Status != StatusUnlocked {
		t.Fatalf("got %+v", got)
	}
	pubAuths := h.auths["disney.api.edge.bamgrid.com /v1/public/graphql"]
	if len(pubAuths) != 1 || pubAuths[0] != "Bearer "+disneyCanaryAccess {
		t.Fatalf("pub Authorization mismatch: %q", pubAuths)
	}
}
