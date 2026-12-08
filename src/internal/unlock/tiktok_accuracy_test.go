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
	"net/url"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

type tikTokRouteRecorder struct {
	mu   sync.Mutex
	hits []string
}

func (rec *tikTokRouteRecorder) add(key string) {
	rec.mu.Lock()
	rec.hits = append(rec.hits, key)
	rec.mu.Unlock()
}

// count 按「host 空格 path」精确计数，避免把 /explore 误计入 /。
func (rec *tikTokRouteRecorder) count(key string) int {
	rec.mu.Lock()
	defer rec.mu.Unlock()
	n := 0
	for _, h := range rec.hits {
		if h == key {
			n++
		}
	}
	return n
}

type tikTokTestRoutes struct {
	landing  string
	tiktok   http.HandlerFunc // www.tiktok.com / tiktok.com
	policies http.HandlerFunc // policies.google.com（默认 404）
}

func tikTokReqHost(r *http.Request) string {
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return strings.ToLower(strings.TrimSpace(host))
}

func tikTokTestEnv(t *testing.T, rt tikTokTestRoutes) (*SharedEnv, *tikTokRouteRecorder, func()) {
	t.Helper()
	rec := &tikTokRouteRecorder{}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := tikTokReqHost(r)
		rec.add(host + " " + r.URL.Path)
		switch host {
		case "www.tiktok.com", "tiktok.com", "m.tiktok.com", "evil.example":
			if rt.tiktok != nil {
				rt.tiktok(w, r)
				return
			}
			w.WriteHeader(http.StatusNotFound)
		case "policies.google.com":
			if rt.policies != nil {
				rt.policies(w, r)
				return
			}
			w.WriteHeader(http.StatusNotFound)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	tr := srv.Client().Transport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	tr.DialContext = redirectToLocalServer(srv)
	landing := rt.landing
	if landing == "" {
		landing = "US"
	}
	return &SharedEnv{BaseTransport: tr, LandingCountry: landing}, rec, func() {
		tr.CloseIdleConnections()
		srv.Close()
	}
}

func tikTokRehydrationDoc(region string, extraScopes string) string {
	app := `{"language":"en","appId":1233,"botType":"others","abTestVersion":{"parameters":{"studioDownloadEntrance":{"regions":["BY","US","HK","CN"]}}}}`
	if region != "<raw>" {
		app = `{"language":"en","region":` + fmt.Sprintf("%q", region) + `,"appId":1233,"botType":"others"}`
	}
	scopes := `"webapp.app-context":` + app
	if extraScopes != "" {
		scopes += "," + extraScopes
	}
	return `<!doctype html><html><head><title>TikTok</title>` +
		`<script id="service-region" type="application/json">{"vregion":"US-EastRed","vgeo":"VGeo-EU"}</script>` +
		`</head><body><div id="app"></div>` +
		`<script id="__UNIVERSAL_DATA_FOR_REHYDRATION__" type="application/json">{"__DEFAULT_SCOPE__":{` + scopes + `}}</script>` +
		`</body></html>`
}

const tikTokExploreScope = `"webapp.explore":{"statusCode":0,"itemList":[{"id":"7310000000000000001","author":{"region":"US"},"locationCreated":"SZ","desc":"Just a moment... cf_chl access denied"}]}`

func tikTokStaticHandler(body string) http.HandlerFunc {
	return tikTokStatusHandler(http.StatusOK, body)
}

func tikTokStatusHandler(code int, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(code)
		_, _ = io.WriteString(w, body)
	}
}

// 与 .github/workflows/node-checker-run.yml 的 TikTok 聚合正则保持一致：只允许固定枚举与计数。
var (
	ttTestBuckets = `none|lt64k|lt128k|lt256k|lt512k|lt768k|lt1m|lt2m|ge2m`
	ttTestCodes   = `ok|region_blocked|login_wall|soft_block_shell|bot_detected|challenge|rate_limited|forbidden|http_error|foreign_redirect|neterr|timeout|no_region|invalid_region|invalid_state|truncated_state|missing_state|empty_scope|not_probed`
	ttTestFullRe  = regexp.MustCompile(`^(explore|root):(rehydration|sigi)/(content|context_only|empty|-)/(` + ttTestCodes + `)/([A-Z]{2}|-)\.s(\d{1,2})\.(other|nonstd|none)\.(` + ttTestBuckets + `)$`)
	ttTestShortRe = regexp.MustCompile(`^(explore|root):(` + ttTestCodes + `)\.(` + ttTestBuckets + `)$`)
	ttTestCrossRe = regexp.MustCompile(`^cross:land=([A-Z]{2}|-)\.gpol=([A-Z]{2}|ambig|err|skip)\.d(\d)$`)
	ttTestTailRe  = regexp.MustCompile(`\[([^\[\]]*)\]\s*$`)
)

func assertTikTokDiagSafe(t *testing.T, r Result) {
	t.Helper()
	m := ttTestTailRe.FindStringSubmatch(r.Evidence)
	if m == nil {
		t.Fatalf("missing bracketed diag tokens in %q", r.Evidence)
	}
	toks := strings.Fields(m[1])
	if len(toks) != 3 {
		t.Fatalf("want 3 diag tokens (explore root cross), got %v in %q", toks, r.Evidence)
	}
	if !ttTestFullRe.MatchString(toks[0]) && !ttTestShortRe.MatchString(toks[0]) {
		t.Errorf("explore token rejected by allowlist: %q", toks[0])
	}
	if !ttTestFullRe.MatchString(toks[1]) && !ttTestShortRe.MatchString(toks[1]) {
		t.Errorf("root token rejected by allowlist: %q", toks[1])
	}
	if !ttTestCrossRe.MatchString(toks[2]) {
		t.Errorf("cross token rejected by allowlist: %q", toks[2])
	}
}

type tikTokCase struct {
	name        string
	code        int
	body        string
	landing     string
	wantStatus  Status
	wantRegion  string
	wantSource  string
	wantReason  string
	wantCat     string
	wantExplore int
	wantRoot    int
}

func TestTikTokStructuredRegionBindingAndDecoys(t *testing.T) {
	cases := []tikTokCase{
		{
			name:       "viewer AT wins over service-region creator locationCreated and AB list",
			body:       tikTokRehydrationDoc("AT", tikTokExploreScope+`,"webapp.user-detail":{"statusCode":0,"userInfo":{"user":{"uniqueId":"creator","region":"US"}}}`),
			wantStatus: StatusUnlocked, wantRegion: "AT", wantSource: "tiktok_app_context", wantReason: "tiktok_region_ok", wantExplore: 1,
		},
		{
			name:       "foryou oct2026 scope set with updated-items",
			body:       tikTokRehydrationDoc("NL", `"webapp.biz-context":{"os":"windows"},"webapp.i18n-translation":{"en":{"a":"b"}},"seo.abtest":{"vid":"v1"},"webapp.updated-items":{"itemList":[]},"webapp.a-b":{"x":1}`),
			wantStatus: StatusUnlocked, wantRegion: "NL", wantSource: "tiktok_app_context", wantReason: "tiktok_region_ok", wantExplore: 1,
		},
		{
			name:       "data-id decoy script ignored while unquoted real id parsed",
			body:       `<html><head><title>TikTok</title></head><body><script data-id="__UNIVERSAL_DATA_FOR_REHYDRATION__" type="application/json">{"__DEFAULT_SCOPE__":{"webapp.app-context":{"region":"US"},"webapp.explore":{"itemList":[1]}}}</script><script type="application/json" id=__UNIVERSAL_DATA_FOR_REHYDRATION__>{"__DEFAULT_SCOPE__":{"webapp.app-context":{"region":"SE","botType":"others"},"webapp.updated-items":{"itemList":[1]}}}</script></body></html>`,
			wantStatus: StatusUnlocked, wantRegion: "SE", wantSource: "tiktok_app_context", wantReason: "tiktok_region_ok", wantExplore: 1,
		},
		{
			name:       "data-id decoy without real id is not state",
			body:       `<html><head><title>TikTok</title></head><body><script data-id="__UNIVERSAL_DATA_FOR_REHYDRATION__" type="application/json">{"__DEFAULT_SCOPE__":{"webapp.app-context":{"region":"US"},"webapp.explore":{"itemList":[1]}}}</script></body></html>`,
			wantStatus: StatusError, wantReason: "insufficient_evidence", wantCat: "证据不足", wantExplore: 1, wantRoot: 1,
		},
		{
			name:       "auth-only scope without redirect is not content",
			body:       tikTokRehydrationDoc("US", `"webapp.login-context":{"redirect":"/login"},"webapp.login":{"tab":"phone"}`),
			wantStatus: StatusError, wantRegion: "US", wantSource: "tiktok_app_context", wantReason: "soft_block_shell", wantCat: "风控", wantExplore: 1, wantRoot: 1,
		},
		{
			name:       "captcha hydration scope is challenge",
			body:       tikTokRehydrationDoc("US", `"webapp.captcha-verify":{"challenge":"slide"}`),
			wantStatus: StatusError, wantRegion: "US", wantSource: "tiktok_app_context", wantReason: "challenge", wantCat: "风控", wantExplore: 1, wantRoot: 0,
		},
		{
			name:       "lowercase iso2 normalized",
			body:       tikTokRehydrationDoc("de", tikTokExploreScope),
			wantStatus: StatusUnlocked, wantRegion: "DE", wantSource: "tiktok_app_context", wantReason: "tiktok_region_ok", wantExplore: 1,
		},
		{
			name:       "single quoted id after type",
			body:       `<html><head><title>TikTok</title></head><body><script type="application/json" data-x='1' id='__UNIVERSAL_DATA_FOR_REHYDRATION__'>{"__DEFAULT_SCOPE__":{"webapp.app-context":{"region":"GB","botType":"others"},"webapp.updated-items":{"itemList":[1]}}}</script></body></html>`,
			wantStatus: StatusUnlocked, wantRegion: "GB", wantSource: "tiktok_app_context", wantReason: "tiktok_region_ok", wantExplore: 1,
		},
		{
			name:       "escaped closing script inside caption",
			body:       strings.Replace(tikTokRehydrationDoc("JP", tikTokExploreScope), "Just a moment...", `Just <\/script> a moment...`, 1),
			wantStatus: StatusUnlocked, wantRegion: "JP", wantSource: "tiktok_app_context", wantReason: "tiktok_region_ok", wantExplore: 1,
		},
		{
			name: "double hop landing US but TikTok sees DE",
			body: tikTokRehydrationDoc("DE", tikTokExploreScope), landing: "US",
			wantStatus: StatusUnlocked, wantRegion: "DE", wantSource: "tiktok_app_context", wantReason: "tiktok_region_ok", wantExplore: 1,
		},
		{
			name: "RU web browsing not in withdrawn set",
			body: tikTokRehydrationDoc("RU", tikTokExploreScope), landing: "RU",
			wantStatus: StatusUnlocked, wantRegion: "RU", wantSource: "tiktok_app_context", wantReason: "tiktok_region_ok", wantExplore: 1,
		},
		{
			name:       "app-context only soft block on both pages",
			body:       tikTokRehydrationDoc("US", ""),
			wantStatus: StatusError, wantRegion: "US", wantSource: "tiktok_app_context", wantReason: "soft_block_shell", wantCat: "风控", wantExplore: 1, wantRoot: 1,
		},
		{
			name:       "context-only scopes do not count as content",
			body:       tikTokRehydrationDoc("US", `"webapp.biz-context":{"os":"windows"},"webapp.i18n-translation":{},"seo.abtest":{"vid":"v1"},"webapp.a-b":{"x":1}`),
			wantStatus: StatusError, wantRegion: "US", wantSource: "tiktok_app_context", wantReason: "soft_block_shell", wantCat: "风控", wantExplore: 1, wantRoot: 1,
		},
		{
			name:       "nonzero detail status alone is not unlock proof",
			body:       tikTokRehydrationDoc("US", `"webapp.video-detail":{"statusCode":10204,"statusMsg":"status_video_unavailable","itemInfo":{"itemStruct":{"author":{"region":"US"}}}}`),
			wantStatus: StatusError, wantRegion: "US", wantSource: "tiktok_app_context", wantReason: "soft_block_shell", wantCat: "风控", wantExplore: 1, wantRoot: 1,
		},
		{
			name:       "empty default scope",
			body:       `<html><head><title>TikTok</title></head><body><script id="__UNIVERSAL_DATA_FOR_REHYDRATION__" type="application/json">{"__DEFAULT_SCOPE__":{}}</script></body></html>`,
			wantStatus: StatusError, wantReason: "invalid_state", wantCat: "证据不足", wantExplore: 1, wantRoot: 1,
		},
		{
			name:       "malformed rehydration json",
			body:       `<html><head><title>TikTok</title></head><body><script id="__UNIVERSAL_DATA_FOR_REHYDRATION__" type="application/json">{"__DEFAULT_SCOPE__":</script></body></html>`,
			wantStatus: StatusError, wantReason: "invalid_state", wantCat: "证据不足", wantExplore: 1, wantRoot: 1,
		},
		{
			name:       "creator region never substitutes app-context",
			body:       `<html><head><title>TikTok</title></head><body><script id="__UNIVERSAL_DATA_FOR_REHYDRATION__" type="application/json">{"__DEFAULT_SCOPE__":{"webapp.user-detail":{"statusCode":0,"userInfo":{"user":{"region":"US"}}}}}</script></body></html>`,
			wantStatus: StatusError, wantReason: "no_region", wantCat: "证据不足", wantExplore: 1, wantRoot: 1,
		},
		{
			name:       "null app-context region",
			body:       strings.Replace(tikTokRehydrationDoc("<raw>", tikTokExploreScope), `"appId":1233`, `"region":null,"appId":1233`, 1),
			wantStatus: StatusError, wantReason: "no_region", wantCat: "证据不足", wantExplore: 1, wantRoot: 1,
		},
		{
			name:       "numeric app-context region",
			body:       strings.Replace(tikTokRehydrationDoc("<raw>", tikTokExploreScope), `"appId":1233`, `"region":1233,"appId":1233`, 1),
			wantStatus: StatusError, wantReason: "invalid_region", wantCat: "证据不足", wantExplore: 1, wantRoot: 1,
		},
		{
			name:       "bare region outside state rejected",
			body:       `<html><head><title>TikTok</title></head><body>{"region":"US"}</body></html>`,
			wantStatus: StatusError, wantReason: "insufficient_evidence", wantCat: "证据不足", wantExplore: 1, wantRoot: 1,
		},
		{
			name:       "please wait JS gate",
			body:       `<html><head><title>Please wait...</title></head><body>Please wait...</body></html>`,
			wantStatus: StatusError, wantReason: "bot_detected", wantCat: "风控", wantExplore: 1, wantRoot: 1,
		},
		{
			name:       "cloudflare title challenge no root retry",
			code:       200,
			body:       `<html><head><title>Just a moment...</title></head><body>cf_chl {"region":"US"}</body></html>`,
			wantStatus: StatusError, wantReason: "challenge", wantCat: "风控", wantExplore: 1, wantRoot: 0,
		},
		{
			name:       "tiktok captcha container beats healthy state",
			body:       strings.Replace(tikTokRehydrationDoc("US", tikTokExploreScope), `<div id="app"></div>`, `<div id="app"></div><div id="captcha-verify-container"></div>`, 1),
			wantStatus: StatusError, wantRegion: "US", wantSource: "tiktok_app_context", wantReason: "challenge", wantCat: "风控", wantExplore: 1, wantRoot: 0,
		},
		{
			name:       "secsdk waf challenge",
			body:       `<html><head><title>TikTok</title></head><body><script>window._wafchallengeid="x";secsdk-captcha</script></body></html>`,
			wantStatus: StatusError, wantReason: "challenge", wantCat: "风控", wantExplore: 1, wantRoot: 0,
		},
		{
			name:       "plain access denied body",
			body:       `Access Denied`,
			wantStatus: StatusError, wantReason: "challenge", wantCat: "风控", wantExplore: 1, wantRoot: 0,
		},
		{
			name:       "service unavailable curly apostrophe",
			body:       strings.Replace(tikTokRehydrationDoc("HK", tikTokExploreScope), `<div id="app"></div>`, `<div id="app">TikTok isn’t available in your region</div>`, 1),
			landing:    "HK",
			wantStatus: StatusLocked, wantRegion: "HK", wantSource: "tiktok_app_context", wantReason: "region_blocked", wantExplore: 1, wantRoot: 0,
		},
		{
			name:       "service unavailable html entity",
			body:       `<html><head><title>TikTok</title></head><body><h1>TikTok isn&#x27;t available in your country</h1></body></html>`,
			wantStatus: StatusLocked, wantReason: "region_blocked", wantExplore: 1, wantRoot: 0,
		},
		{
			name:       "video scoped visible notice is not service block",
			body:       strings.Replace(tikTokRehydrationDoc("US", tikTokExploreScope), `<div id="app"></div>`, `<div id="app">This video is not available in your region</div>`, 1),
			wantStatus: StatusUnlocked, wantRegion: "US", wantSource: "tiktok_app_context", wantReason: "tiktok_region_ok", wantExplore: 1,
		},
		{
			name: "429 no root retry",
			code: http.StatusTooManyRequests, body: "rate limited",
			wantStatus: StatusError, wantReason: "rate_limited", wantCat: "风控", wantExplore: 1, wantRoot: 0,
		},
		{
			name: "ambiguous 403 no root retry",
			code: http.StatusForbidden, body: "Forbidden",
			wantStatus: StatusError, wantReason: "forbidden_ambiguous", wantCat: "风控", wantExplore: 1, wantRoot: 0,
		},
		{
			name: "503 no root retry",
			code: http.StatusServiceUnavailable, body: "upstream error",
			wantStatus: StatusError, wantReason: "http_error", wantCat: "请求失败", wantExplore: 1, wantRoot: 0,
		},
	}
	for _, invalid := range []string{"XX", "AN", "UK", "USA", "US-EastRed", "JA"} {
		cases = append(cases, tikTokCase{
			name:       "reject non-strict region " + invalid,
			body:       tikTokRehydrationDoc(invalid, tikTokExploreScope),
			wantStatus: StatusError, wantReason: "invalid_region", wantCat: "证据不足", wantExplore: 1, wantRoot: 1,
		})
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			code := tc.code
			if code == 0 {
				code = http.StatusOK
			}
			env, rec, cleanup := tikTokTestEnv(t, tikTokTestRoutes{landing: tc.landing, tiktok: tikTokStatusHandler(code, tc.body)})
			defer cleanup()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			got := detectTikTok(ctx, env)
			if got.Status != tc.wantStatus || got.Region != tc.wantRegion || got.RegionSource != tc.wantSource || got.Reason != tc.wantReason {
				t.Fatalf("got status=%v region=%q src=%q reason=%q err=%v; want %v/%q/%q/%q",
					got.Status, got.Region, got.RegionSource, got.Reason, got.Err, tc.wantStatus, tc.wantRegion, tc.wantSource, tc.wantReason)
			}
			if cat := got.UncertainCategory(); cat != tc.wantCat {
				t.Fatalf("UncertainCategory=%q want %q (%+v)", cat, tc.wantCat, got)
			}
			if n := rec.count("www.tiktok.com /explore"); n != tc.wantExplore {
				t.Fatalf("/explore hits=%d want %d (%v)", n, tc.wantExplore, rec.hits)
			}
			if n := rec.count("www.tiktok.com /"); n != tc.wantRoot {
				t.Fatalf("/ hits=%d want %d (%v)", n, tc.wantRoot, rec.hits)
			}
			if n := rec.count("policies.google.com /terms"); n != 0 {
				t.Fatalf("non-withdrawn path must not query policies.google.com, hits=%v", rec.hits)
			}
			if tc.wantStatus == StatusUnlocked {
				if cell := got.FormatCellWithRegion("√", "×", true); cell != "√ "+tc.wantRegion {
					t.Fatalf("CSV cell=%q want %q", cell, "√ "+tc.wantRegion)
				}
			} else if cell := got.FormatCellWithRegion("√", "×", true); cell != "×" && cell != "-" {
				t.Fatalf("non-unlocked cell leaked region: %q", cell)
			}
			assertTikTokDiagSafe(t, got)
		})
	}
}

func TestTikTokRedirectsAndHostTrust(t *testing.T) {
	for _, target := range []string{"/about", "/about/", "/about?lang=en", "/unavailable", "/region-unavailable?lang=en"} {
		t.Run("blocked redirect "+target, func(t *testing.T) {
			env, rec, cleanup := tikTokTestEnv(t, tikTokTestRoutes{
				landing: "HK",
				tiktok: func(w http.ResponseWriter, r *http.Request) {
					if r.URL.Path == "/explore" {
						http.Redirect(w, r, target, http.StatusFound)
						return
					}
					tikTokStaticHandler(tikTokRehydrationDoc("HK", ""))(w, r)
				},
			})
			defer cleanup()
			got := detectTikTok(context.Background(), env)
			if got.Status != StatusLocked || got.Reason != "region_blocked" {
				t.Fatalf("got %+v, want Locked/region_blocked", got)
			}
			if len(rec.hits) != 2 {
				t.Fatalf("conclusive block must not probe root: %v", rec.hits)
			}
			assertTikTokDiagSafe(t, got)
		})
	}

	for _, tc := range []struct {
		name   string
		target string
	}{
		{"foreign host", "https://evil.example/explore"},
		{"lookalike host", "https://www.tiktok.com.evil.example/explore"},
		{"mobile host not allowlisted", "https://m.tiktok.com/explore"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env, rec, cleanup := tikTokTestEnv(t, tikTokTestRoutes{
				tiktok: func(w http.ResponseWriter, r *http.Request) {
					if tikTokReqHost(r) == "www.tiktok.com" && r.URL.Path == "/explore" {
						http.Redirect(w, r, tc.target, http.StatusFound)
						return
					}
					tikTokStaticHandler(tikTokRehydrationDoc("US", tikTokExploreScope))(w, r)
				},
			})
			defer cleanup()
			got := detectTikTok(context.Background(), env)
			if got.Status != StatusError || got.Reason != "foreign_redirect" {
				t.Fatalf("got %+v, want Error/foreign_redirect", got)
			}
			if len(rec.hits) != 2 {
				t.Fatalf("foreign redirect must stop after final hop: %v", rec.hits)
			}
			assertTikTokDiagSafe(t, got)
		})
	}

	t.Run("explore login wall falls back to healthy root once", func(t *testing.T) {
		env, rec, cleanup := tikTokTestEnv(t, tikTokTestRoutes{
			landing: "IT",
			tiktok: func(w http.ResponseWriter, r *http.Request) {
				switch r.URL.Path {
				case "/explore":
					http.Redirect(w, r, "/login?redirect_url=%2Fexplore", http.StatusFound)
				case "/login":
					tikTokStaticHandler(tikTokRehydrationDoc("IT", ""))(w, r)
				case "/":
					tikTokStaticHandler(tikTokRehydrationDoc("IT", `"webapp.updated-items":{"itemList":[1,2]}`))(w, r)
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			},
		})
		defer cleanup()
		got := detectTikTok(context.Background(), env)
		if got.Status != StatusUnlocked || got.Region != "IT" || got.Reason != "tiktok_region_ok" {
			t.Fatalf("got %+v", got)
		}
		if len(rec.hits) != 3 || rec.hits[0] != "www.tiktok.com /explore" || rec.hits[1] != "www.tiktok.com /login" || rec.hits[2] != "www.tiktok.com /" {
			t.Fatalf("unexpected request sequence: %v", rec.hits)
		}
		if !strings.Contains(got.Evidence, "/login_wall/") || !strings.Contains(got.Evidence, "root:rehydration/content/ok/IT.") {
			t.Fatalf("diag lost explore login_wall or root ok: %q", got.Evidence)
		}
		assertTikTokDiagSafe(t, got)
	})

	t.Run("explore soft shell falls back to healthy root", func(t *testing.T) {
		env, _, cleanup := tikTokTestEnv(t, tikTokTestRoutes{
			tiktok: func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/explore" {
					tikTokStaticHandler(tikTokRehydrationDoc("TW", ""))(w, r)
					return
				}
				tikTokStaticHandler(tikTokRehydrationDoc("TW", tikTokExploreScope))(w, r)
			},
		})
		defer cleanup()
		got := detectTikTok(context.Background(), env)
		if got.Status != StatusUnlocked || got.Region != "TW" || !strings.Contains(got.Evidence, "explore:rehydration/context_only/soft_block_shell/TW.") {
			t.Fatalf("got %+v", got)
		}
		assertTikTokDiagSafe(t, got)
	})

	t.Run("login wall everywhere stays unknown not locked", func(t *testing.T) {
		env, _, cleanup := tikTokTestEnv(t, tikTokTestRoutes{
			tiktok: func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/login" {
					http.Redirect(w, r, "/login", http.StatusFound)
					return
				}
				tikTokStaticHandler(tikTokRehydrationDoc("US", ""))(w, r)
			},
		})
		defer cleanup()
		got := detectTikTok(context.Background(), env)
		if got.Status != StatusError || got.Reason != "login_wall" || got.UncertainCategory() != "证据不足" || isTransientNetError(got.Err) {
			t.Fatalf("got %+v transient=%v", got, isTransientNetError(got.Err))
		}
		assertTikTokDiagSafe(t, got)
	})

	for _, tc := range []struct {
		raw  string
		want bool
	}{
		{"https://www.tiktok.com/explore", true},
		{"https://tiktok.com/", true},
		{"https://www.tiktok.com:443/about", true},
		{"http://www.tiktok.com/explore", false},
		{"https://www.tiktok.com:8443/explore", false},
		{"https://user@www.tiktok.com/explore", false},
		{"https://m.tiktok.com/", false},
		{"https://www.tiktok.com.evil.example/", false},
		{"", false},
	} {
		u, _ := url.Parse(tc.raw)
		if got := isTikTokTrustedURL(u); got != tc.want {
			t.Errorf("isTikTokTrustedURL(%q)=%v want %v", tc.raw, got, tc.want)
		}
	}
}

func TestTikTokWithdrawnRegionCrossCheck(t *testing.T) {
	cases := []struct {
		name       string
		region     string
		landing    string
		policies   http.HandlerFunc
		wantStatus Status
		wantReason string
		wantCross  string
	}{
		{"CN corroborated by Google CHN behind IT relay", "CN", "IT", policiesBody("CHN"), StatusLocked, "region_blocked", "cross:land=IT.gpol=CN.d1"},
		{"CN contradicted by IT landing and ITA policies", "CN", "IT", policiesBody("ITA"), StatusError, "suspect_region", "cross:land=IT.gpol=IT.d1"},
		{"HK corroborated by landing even if policies down", "HK", "HK", nil, StatusLocked, "region_blocked", "cross:land=HK.gpol=err.d0"},
		{"HK uncorroborated behind IT landing", "HK", "IT", policiesBody("ITA"), StatusError, "suspect_region", "cross:land=IT.gpol=IT.d1"},
		{"IN corroborated by Google IND", "IN", "US", policiesBody("IND"), StatusLocked, "region_blocked", "cross:land=US.gpol=IN.d1"},
		{"IN uncorroborated when policies errors", "IN", "US", nil, StatusError, "suspect_region", "cross:land=US.gpol=err.d0"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env, rec, cleanup := tikTokTestEnv(t, tikTokTestRoutes{
				landing:  tc.landing,
				tiktok:   tikTokStaticHandler(tikTokRehydrationDoc(tc.region, tikTokExploreScope)),
				policies: tc.policies,
			})
			defer cleanup()
			got := detectTikTok(context.Background(), env)
			if got.Status != tc.wantStatus || got.Reason != tc.wantReason || got.Region != tc.region || got.RegionSource != "tiktok_app_context" {
				t.Fatalf("got %+v", got)
			}
			if !strings.Contains(got.Evidence, tc.wantCross) {
				t.Fatalf("evidence %q missing %q", got.Evidence, tc.wantCross)
			}
			if rec.count("policies.google.com /terms") != 1 {
				t.Fatalf("withdrawn region should single-flight policies once: %v", rec.hits)
			}
			if rec.count("www.tiktok.com /explore") != 1 || len(rec.hits) != 2 {
				t.Fatalf("healthy page must not probe root: %v", rec.hits)
			}
			assertTikTokDiagSafe(t, got)
		})
	}
}

func TestTikTokLegacySIGIState(t *testing.T) {
	cases := []struct {
		name       string
		body       string
		wantStatus Status
		wantRegion string
		wantReason string
	}{
		{
			name:       "SIGI_STATE script with ItemModule",
			body:       `<html><head><title>TikTok</title></head><body><script id="SIGI_STATE" type="application/json">{"AppContext":{"appContext":{"$region":"NL","user":{"region":"US"}}},"ItemModule":{"7123":{"id":"7123","author":"creator"}},"UserModule":{"users":{}}}</script></body></html>`,
			wantStatus: StatusUnlocked, wantRegion: "NL", wantReason: "tiktok_region_ok",
		},
		{
			name:       "sigi-persisted-data window assignment",
			body:       `<html><head><title>TikTok</title></head><body><script id="sigi-persisted-data">window['SIGI_STATE']={"AppContext":{"appContext":{"$region":"JP"}},"UserModule":{"users":{"creator":{"uniqueId":"creator"}}}};</script></body></html>`,
			wantStatus: StatusUnlocked, wantRegion: "JP", wantReason: "tiktok_region_ok",
		},
		{
			name:       "SIGI_STATE app context only",
			body:       `<html><head><title>TikTok</title></head><body><script id="SIGI_STATE" type="application/json">{"AppContext":{"appContext":{"$region":"NL"}},"ItemModule":{},"UserModule":{"users":{}}}</script></body></html>`,
			wantStatus: StatusError, wantRegion: "NL", wantReason: "soft_block_shell",
		},
		{
			name:       "SIGI_STATE UK alias rejected",
			body:       `<html><head><title>TikTok</title></head><body><script id="SIGI_STATE" type="application/json">{"AppContext":{"appContext":{"$region":"UK"}},"ItemModule":{"1":{"id":"1"}}}</script></body></html>`,
			wantStatus: StatusError, wantReason: "invalid_region",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env, _, cleanup := tikTokTestEnv(t, tikTokTestRoutes{tiktok: tikTokStaticHandler(tc.body)})
			defer cleanup()
			got := detectTikTok(context.Background(), env)
			if got.Status != tc.wantStatus || got.Region != tc.wantRegion || got.Reason != tc.wantReason {
				t.Fatalf("got %+v", got)
			}
			wantSource := ""
			if tc.wantRegion != "" {
				wantSource = "tiktok_sigi_context"
			}
			if got.RegionSource != wantSource {
				t.Fatalf("RegionSource=%q want %q", got.RegionSource, wantSource)
			}
			assertTikTokDiagSafe(t, got)
		})
	}
}

func TestTikTokTransportTruncationAndRetry(t *testing.T) {
	def, ok := GetPlatform("tiktok")
	if !ok {
		t.Fatal("tiktok platform not registered")
	}

	t.Run("connection reset preserved through summary error and retried", func(t *testing.T) {
		var calls atomic.Int32
		srv := httptest.NewTLSServer(tikTokStaticHandler(tikTokRehydrationDoc("US", tikTokExploreScope)))
		defer srv.Close()
		tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
		tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			if calls.Add(1) == 1 {
				return nil, &net.OpError{Op: "dial", Net: "tcp", Err: syscall.ECONNRESET}
			}
			return (&net.Dialer{}).DialContext(ctx, "tcp", srv.Listener.Addr().String())
		}
		defer tr.CloseIdleConnections()
		env := &SharedEnv{BaseTransport: tr, LandingCountry: "US"}
		got := detectWithRetry(context.Background(), def, env, 2*time.Second, 2)
		if got.Status != StatusUnlocked || got.Region != "US" || calls.Load() != 2 {
			t.Fatalf("retry got %+v calls=%d", got, calls.Load())
		}
		assertTikTokDiagSafe(t, got)
	})

	t.Run("mid-body truncation returns wrapped unexpected EOF", func(t *testing.T) {
		srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
			_, _ = rw.WriteString("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 50000\r\n\r\n")
			_, _ = rw.WriteString(`<html><head><title>TikTok</title></head><body><script id="__UNIVERSAL_DATA_FOR_REHYDRATION__" type="application/json">{"__DEFAULT_SCOPE__":{"webapp.app-context":{"region":"US"`)
			_ = rw.Flush()
		}))
		defer srv.Close()
		tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, DialContext: redirectToLocalServer(srv)}
		defer tr.CloseIdleConnections()
		got := detectTikTok(context.Background(), &SharedEnv{BaseTransport: tr, LandingCountry: "US"})
		if got.Status != StatusError || got.Reason != "request_error" || !errors.Is(got.Err, io.ErrUnexpectedEOF) || got.UncertainCategory() != "请求失败" {
			t.Fatalf("got %+v unwrap=%v", got, errors.Unwrap(got.Err))
		}
		assertTikTokDiagSafe(t, got)
	})

	t.Run("unclosed state beyond read cap is truncated_state", func(t *testing.T) {
		huge := `<html><head><title>TikTok</title></head><body><script id="__UNIVERSAL_DATA_FOR_REHYDRATION__" type="application/json">{"__DEFAULT_SCOPE__":{"webapp.app-context":{"region":"US","pad":"` +
			strings.Repeat("A", maxTikTokBody+4096)
		env, rec, cleanup := tikTokTestEnv(t, tikTokTestRoutes{tiktok: tikTokStaticHandler(huge)})
		defer cleanup()
		got := detectTikTok(context.Background(), env)
		if got.Status != StatusError || got.Reason != "truncated_state" || isTransientNetError(got.Err) {
			t.Fatalf("got %+v", got)
		}
		if rec.count("www.tiktok.com /explore") != 1 || rec.count("www.tiktok.com /") != 1 {
			t.Fatalf("hits=%v", rec.hits)
		}
		assertTikTokDiagSafe(t, got)
	})

	t.Run("attempt timeout remapped by detectWithRetry", func(t *testing.T) {
		release := make(chan struct{})
		defer close(release)
		env, _, cleanup := tikTokTestEnv(t, tikTokTestRoutes{tiktok: func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-r.Context().Done():
			case <-release:
			}
		}})
		defer cleanup()
		got := detectWithRetry(context.Background(), def, env, 60*time.Millisecond, 0)
		if got.Status != StatusError || got.Reason != "timeout" || got.UncertainCategory() != "超时" {
			t.Fatalf("got status=%v reason=%q cat=%q err=%v", got.Status, got.Reason, got.UncertainCategory(), got.Err)
		}
		assertTikTokDiagSafe(t, got)
	})
}
