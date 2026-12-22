package unlock

import (
	"context"
	"crypto/tls"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type geminiTestRoutes struct {
	landing  string
	gemini   http.HandlerFunc // gemini.google.com（/app 与 /；未设置时返回 geminiTestDoc(USA)）
	policies http.HandlerFunc // policies.google.com（默认 404，避免把 Gemini mock 回显为独立证据）
	trace    http.HandlerFunc // chatgpt.com/cdn-cgi/trace（默认 404）
}

func geminiTestDoc(inner string) string {
	return `<!doctype html><html><head><title>Google Gemini</title><script>WIZ_global_data={};</script></head><body>` + inner + `</body></html>`
}

func geminiShellDoc(region, ed, xg string) string {
	return `<!doctype html><html><head><title>Google Gemini</title></head><body>` +
		`<script>WIZ_global_data={"SNlM0e":"abc","FdrFJe":"123"};</script>` +
		`<div data-bardchatui>BardChatUi</div>` +
		`<script>AF_initDataCallback({data:[1,null,null,1,2,"` + region + `"]});</script>` +
		`{"45700351":` + ed + `,"45631641":` + xg + `}</body></html>`
}

func geminiTestEnv(t *testing.T, rt geminiTestRoutes) (*SharedEnv, func()) {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch strings.ToLower(r.Host) {
		case "gemini.google.com":
			if rt.gemini != nil {
				rt.gemini(w, r)
				return
			}
			_, _ = io.WriteString(w, geminiShellDoc("USA", "true", "true"))
		case "policies.google.com":
			if rt.policies != nil {
				rt.policies(w, r)
				return
			}
			w.WriteHeader(http.StatusNotFound)
		case "chatgpt.com":
			if rt.trace != nil {
				rt.trace(w, r)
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
	return &SharedEnv{BaseTransport: tr, LandingCountry: landing}, func() {
		tr.CloseIdleConnections()
		srv.Close()
	}
}

func policiesBody(a3 string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `<html><head><title>Terms</title></head><body>[null,2,1,200,"`+a3+`"]</body></html>`)
	}
}

func traceBody(cc string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "fl=1\nh=chatgpt.com\nloc="+cc+"\ntls=TLSv1.3\n")
	}
}

func TestGeminiCrossSourceRegionGuards(t *testing.T) {
	cases := []struct {
		name       string
		landing    string
		body       string
		policies   http.HandlerFunc
		trace      http.HandlerFunc
		want       Status
		wantReason string
		wantRegion string
		wantPage   string
	}{
		{
			name:       "main CHN refuted by Google policies IT and CF IT is not locked",
			landing:    "IT",
			body:       geminiShellDoc("CHN", "false", "false"),
			policies:   policiesBody("ITA"),
			trace:      traceBody("IT"),
			want:       StatusError,
			wantReason: "region_conflict",
			wantPage:   "CHN",
		},
		{
			name:       "main CHN with Google and CF restricted-attribute conflict stays unknown",
			landing:    "IT",
			body:       geminiShellDoc("CHN", "false", "false"),
			policies:   policiesBody("CHN"),
			trace:      traceBody("IT"),
			want:       StatusError,
			wantReason: "region_conflict",
			wantPage:   "CHN",
		},
		{
			name:       "main CHN refuted by CF edge when policies unavailable",
			landing:    "IT",
			body:       geminiShellDoc("CHN", "false", "false"),
			trace:      traceBody("IT"),
			want:       StatusError,
			wantReason: "region_conflict",
			wantPage:   "CHN",
		},
		{
			name:       "main CHN corroborated by CF edge when policies unavailable",
			landing:    "IT",
			body:       geminiShellDoc("CHN", "false", "false"),
			trace:      traceBody("CN"),
			want:       StatusLocked,
			wantReason: "policy_region_blocked",
			wantRegion: "CHN",
		},
		{
			name:       "main IRN on TH landing without independent corroboration stays unknown",
			landing:    "TH",
			body:       geminiShellDoc("IRN", "false", "false"),
			want:       StatusError,
			wantReason: "region_conflict",
			wantPage:   "IRN",
		},
		{
			name:       "main RUS on RU landing stays locked without cross source",
			landing:    "RU",
			body:       geminiShellDoc("RUS", "false", "false"),
			want:       StatusLocked,
			wantReason: "policy_region_blocked",
			wantRegion: "RUS",
		},
		{
			name:       "supported DEU relayed from PL landing corroborated by policies DEU",
			landing:    "PL",
			body:       geminiShellDoc("DEU", "false", "false"),
			policies:   policiesBody("DEU"),
			want:       StatusUnlocked,
			wantReason: "gemini_region_corroborated",
			wantRegion: "DEU",
		},
		{
			name:       "supported USA refuted by Google policies CHN stays unknown",
			landing:    "IT",
			body:       geminiShellDoc("USA", "true", "true"),
			policies:   policiesBody("CHN"),
			want:       StatusError,
			wantReason: "region_conflict",
			wantPage:   "USA",
		},
		{
			name:       "supported USA from CN landing without corroboration stays unknown",
			landing:    "CN",
			body:       geminiShellDoc("USA", "true", "true"),
			want:       StatusError,
			wantReason: "region_conflict",
			wantPage:   "USA",
		},
		{
			name:       "alt RUS agreeing with RU landing keeps lock when cross down",
			landing:    "RU",
			body:       geminiTestDoc(`x,2,1,200,"RUS"`),
			want:       StatusLocked,
			wantReason: "policy_region_blocked",
			wantRegion: "RUS",
		},
		{
			name:       "different restricted countries are not independent corroboration",
			landing:    "US",
			body:       geminiShellDoc("CHN", "false", "false"),
			policies:   policiesBody("RUS"),
			want:       StatusError,
			wantReason: "region_conflict",
			wantPage:   "CHN",
		},
		{
			name:       "alt restricted candidate with another restricted landing stays unknown",
			landing:    "IR",
			body:       geminiTestDoc(`x,2,1,200,"CHN"`),
			want:       StatusError,
			wantReason: "suspect_region",
			wantPage:   "CHN",
		},
		{
			name:       "CF restricted signal is not ignored when Google agrees with page",
			landing:    "IT",
			body:       geminiShellDoc("USA", "true", "true"),
			policies:   policiesBody("USA"),
			trace:      traceBody("CN"),
			want:       StatusError,
			wantReason: "region_conflict",
			wantPage:   "USA",
		},
		{
			name:       "HK is officially supported not legacy blocked",
			landing:    "HK",
			body:       geminiShellDoc("HKG", "false", "false"),
			want:       StatusUnlocked,
			wantReason: "gemini_region_ok",
			wantRegion: "HKG",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env, cleanup := geminiTestEnv(t, geminiTestRoutes{
				landing:  tc.landing,
				policies: tc.policies,
				trace:    tc.trace,
				gemini: func(w http.ResponseWriter, r *http.Request) {
					_, _ = io.WriteString(w, tc.body)
				},
			})
			defer cleanup()
			got := detectGemini(context.Background(), env)
			if tc.want != StatusError && tc.wantPage == "" {
				tc.wantPage = tc.wantRegion
			}
			if got.Status != tc.want || got.Reason != tc.wantReason || got.Region != tc.wantRegion || got.PageRegion != tc.wantPage {
				t.Fatalf("got status=%v reason=%s region=%q page=%q evidence=%s err=%v; want %v/%s/%q/page=%q",
					got.Status, got.Reason, got.Region, got.PageRegion, got.Evidence, got.Err, tc.want, tc.wantReason, tc.wantRegion, tc.wantPage)
			}
			if !strings.Contains(got.Evidence, "app:") || !strings.Contains(got.Evidence, "root:") {
				t.Fatalf("missing safe diag tokens: %s", got.Evidence)
			}
		})
	}
}

func TestGeminiMultiValueAndCrossPageConflicts(t *testing.T) {
	t.Run("main and alt disagree", func(t *testing.T) {
		doc := geminiTestDoc(`[1,null,null,1,2,"CHN"]<script>[null,2,1,200,"ITA"]</script>`)
		env, cleanup := geminiTestEnv(t, geminiTestRoutes{
			landing:  "IT",
			policies: policiesBody("ITA"),
			gemini: func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.WriteString(w, doc)
			},
		})
		defer cleanup()
		got := detectGemini(context.Background(), env)
		if got.Status != StatusError || got.Reason != "region_ambiguous" {
			t.Fatalf("main/alt split must not auto-lock or auto-unlock: %+v", got)
		}
	})

	t.Run("multiple distinct main codes", func(t *testing.T) {
		doc := geminiTestDoc(`[1,null,null,1,2,"USA"]<script>[1,null,null,3,4,"CHN"]</script>`)
		env, cleanup := geminiTestEnv(t, geminiTestRoutes{
			landing:  "IT",
			policies: policiesBody("ITA"),
			gemini: func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.WriteString(w, doc)
			},
		})
		defer cleanup()
		got := detectGemini(context.Background(), env)
		if got.Status != StatusError || got.Reason != "region_ambiguous" {
			t.Fatalf("multi-code main match must be ambiguous: %+v", got)
		}
	})

	t.Run("app locked candidate vs root supported candidate", func(t *testing.T) {
		env, cleanup := geminiTestEnv(t, geminiTestRoutes{
			landing:  "IT",
			policies: policiesBody("ITA"),
			gemini: func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/app" {
					_, _ = io.WriteString(w, geminiShellDoc("CHN", "false", "false"))
					return
				}
				_, _ = io.WriteString(w, geminiShellDoc("ITA", "false", "false"))
			},
		})
		defer cleanup()
		got := detectGemini(context.Background(), env)
		if got.Status != StatusError || got.Reason != "contradictory_pages" || got.PageRegion != "CHN" {
			t.Fatalf("cross-page blocked-status split must stay unknown: %+v", got)
		}
	})

	t.Run("different supported page countries need independent confirmation", func(t *testing.T) {
		env, cleanup := geminiTestEnv(t, geminiTestRoutes{
			landing: "US",
			gemini: func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/app" {
					_, _ = io.WriteString(w, geminiShellDoc("USA", "false", "false"))
					return
				}
				_, _ = io.WriteString(w, geminiShellDoc("DEU", "false", "false"))
			},
		})
		defer cleanup()
		got := detectGemini(context.Background(), env)
		if got.Status != StatusError || got.Reason != "region_conflict" || got.Region != "" {
			t.Fatalf("unconfirmed cross-page countries must not select one: %+v", got)
		}
	})

	t.Run("independent signal can confirm one supported page country", func(t *testing.T) {
		env, cleanup := geminiTestEnv(t, geminiTestRoutes{
			landing:  "US",
			policies: policiesBody("USA"),
			gemini: func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/app" {
					_, _ = io.WriteString(w, geminiShellDoc("USA", "false", "false"))
					return
				}
				_, _ = io.WriteString(w, geminiShellDoc("DEU", "false", "false"))
			},
		})
		defer cleanup()
		got := detectGemini(context.Background(), env)
		if got.Status != StatusUnlocked || got.Region != "USA" || got.Reason != "gemini_region_corroborated" {
			t.Fatalf("independent confirmation should select the matching country: %+v", got)
		}
	})

	t.Run("different restricted page countries need consistent independent evidence", func(t *testing.T) {
		env, cleanup := geminiTestEnv(t, geminiTestRoutes{
			landing:  "RU",
			policies: policiesBody("RUS"),
			trace:    traceBody("CN"),
			gemini: func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/app" {
					_, _ = io.WriteString(w, geminiShellDoc("CHN", "false", "false"))
					return
				}
				_, _ = io.WriteString(w, geminiShellDoc("RUS", "false", "false"))
			},
		})
		defer cleanup()
		got := detectGemini(context.Background(), env)
		if got.Status != StatusError || got.Reason != "region_conflict" || got.Region != "" {
			t.Fatalf("conflicting restricted countries and signals must stay unknown: %+v", got)
		}
	})

	t.Run("consistent independent evidence selects the restricted page country", func(t *testing.T) {
		env, cleanup := geminiTestEnv(t, geminiTestRoutes{
			landing:  "RU",
			policies: policiesBody("RUS"),
			trace:    traceBody("RU"),
			gemini: func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/app" {
					_, _ = io.WriteString(w, geminiShellDoc("CHN", "false", "false"))
					return
				}
				_, _ = io.WriteString(w, geminiShellDoc("RUS", "false", "false"))
			},
		})
		defer cleanup()
		got := detectGemini(context.Background(), env)
		if got.Status != StatusLocked || got.Region != "RUS" || got.PageRegion != "RUS" {
			t.Fatalf("consistent signals should select RUS rather than the first page: %+v", got)
		}
	})

	t.Run("different restricted page countries without confirmation stay unknown", func(t *testing.T) {
		env, cleanup := geminiTestEnv(t, geminiTestRoutes{
			landing: "RU",
			gemini: func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/app" {
					_, _ = io.WriteString(w, geminiShellDoc("CHN", "false", "false"))
					return
				}
				_, _ = io.WriteString(w, geminiShellDoc("RUS", "false", "false"))
			},
		})
		defer cleanup()
		got := detectGemini(context.Background(), env)
		if got.Status != StatusError || got.Reason != "region_conflict" || got.Region != "" {
			t.Fatalf("unconfirmed restricted page countries must not select one: %+v", got)
		}
	})

	t.Run("invalid alpha3 preserved in page region", func(t *testing.T) {
		env, cleanup := geminiTestEnv(t, geminiTestRoutes{
			landing: "US",
			gemini: func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.WriteString(w, geminiTestDoc(`[1,null,null,1,2,"ZZZ"]`))
			},
		})
		defer cleanup()
		got := detectGemini(context.Background(), env)
		if got.Status != StatusError || got.Reason != "invalid_region" || got.PageRegion != "ZZZ" {
			t.Fatalf("invalid region diag lost: %+v", got)
		}
	})
}

func TestGeminiExplicitUnavailableVariantsAndPageIdentity(t *testing.T) {
	for _, tc := range []struct {
		name  string
		inner string
	}{
		{"official curly apostrophe currently supported", `<h1>Gemini isn’t currently supported in your country.</h1>`},
		{"html entity apostrophe", `<p>Gemini isn&#39;t currently supported in your country.</p>`},
		{"available in your country yet", `<p>Gemini isn't available in your country yet.</p>`},
		{"region variant even with supported code", `[1,null,null,1,2,"USA"]<p>Gemini is not currently supported in your region</p>`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env, cleanup := geminiTestEnv(t, geminiTestRoutes{
				landing: "US",
				gemini: func(w http.ResponseWriter, r *http.Request) {
					_, _ = io.WriteString(w, geminiTestDoc(tc.inner))
				},
			})
			defer cleanup()
			got := detectGemini(context.Background(), env)
			if got.Status != StatusLocked || got.Reason != "policy_region_blocked" || got.RegionSource != "gemini_page_text" {
				t.Fatalf("explicit Gemini unsupported text missed: %+v", got)
			}
		})
	}

	t.Run("generic google text is not gemini unavailable", func(t *testing.T) {
		env, cleanup := geminiTestEnv(t, geminiTestRoutes{
			landing: "US",
			gemini: func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.WriteString(w, geminiShellDoc("USA", "true", "true")+`<footer>This feature is not available in your country</footer>`)
			},
		})
		defer cleanup()
		if got := detectGemini(context.Background(), env); got.Status != StatusUnlocked {
			t.Fatalf("generic text caused false lock/error: %+v", got)
		}
	})

	t.Run("bare array injection without Gemini identity stays unknown", func(t *testing.T) {
		for _, inner := range []string{`[1,null,null,1,2,"USA"]`, `[1,null,null,1,2,"CHN"]`} {
			env, cleanup := geminiTestEnv(t, geminiTestRoutes{
				landing: "US",
				gemini: func(w http.ResponseWriter, r *http.Request) {
					_, _ = io.WriteString(w, `<html><head><title>Portal</title></head><body>`+inner+`</body></html>`)
				},
			})
			got := detectGemini(context.Background(), env)
			cleanup()
			if got.Status != StatusError || got.Reason != "insufficient_evidence" {
				t.Fatalf("unidentified page with %s must not be decided: %+v", inner, got)
			}
		}
	})
}

func TestGeminiBotConsentRateLimitAndMergePriority(t *testing.T) {
	t.Run("direct sorry url and unusual traffic body", func(t *testing.T) {
		for _, handler := range []http.HandlerFunc{
			func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, "https://www.google.com/sorry/index?continue=https://gemini.google.com/", http.StatusFound)
			},
			func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.WriteString(w, `<html><head><title>/sorry/</title></head><body>Our systems have detected unusual traffic from your computer network.<form id="captcha-form"></form></body></html>`)
			},
		} {
			env, cleanup := geminiTestEnv(t, geminiTestRoutes{landing: "DE", gemini: handler})
			got := detectGemini(context.Background(), env)
			cleanup()
			if got.Status != StatusError || got.Reason != "bot_detected" {
				t.Fatalf("want bot_detected, got %+v", got)
			}
		}
	})

	t.Run("http 429 classified rate_limited", func(t *testing.T) {
		env, cleanup := geminiTestEnv(t, geminiTestRoutes{
			landing: "DE",
			gemini: func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusTooManyRequests)
			},
		})
		defer cleanup()
		if got := detectGemini(context.Background(), env); got.Reason != "rate_limited" {
			t.Fatalf("want rate_limited, got %+v", got)
		}
	})

	t.Run("consent redirect sends anon cookie and classifies consent", func(t *testing.T) {
		var sawCookie atomic.Bool
		env, cleanup := geminiTestEnv(t, geminiTestRoutes{
			landing: "DE",
			gemini: func(w http.ResponseWriter, r *http.Request) {
				if strings.Contains(r.Header.Get("Cookie"), "SOCS=") {
					sawCookie.Store(true)
				}
				http.Redirect(w, r, "https://consent.google.com/ml?continue=https://gemini.google.com/", http.StatusFound)
			},
		})
		defer cleanup()
		if got := detectGemini(context.Background(), env); got.Reason != "consent_redirect" || !sawCookie.Load() {
			t.Fatalf("want consent_redirect + SOCS cookie, got %+v cookie=%v", got, sawCookie.Load())
		}
	})

	t.Run("app signin redirect falls back to root page", func(t *testing.T) {
		env, cleanup := geminiTestEnv(t, geminiTestRoutes{
			landing: "TW",
			gemini: func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/app" {
					http.Redirect(w, r, "https://accounts.google.com/ServiceLogin?continue=https://gemini.google.com/app", http.StatusFound)
					return
				}
				_, _ = io.WriteString(w, geminiShellDoc("TWN", "true", "true"))
			},
		})
		defer cleanup()
		if got := detectGemini(context.Background(), env); got.Status != StatusUnlocked || got.Region != "TWN" {
			t.Fatalf("root page should decide when /app only redirects to sign-in: %+v", got)
		}
	})

	t.Run("app bot_detected beats root http 503", func(t *testing.T) {
		env, cleanup := geminiTestEnv(t, geminiTestRoutes{
			landing: "DE",
			gemini: func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/app" {
					_, _ = io.WriteString(w, `Our systems have detected unusual traffic from your computer network`)
					return
				}
				w.WriteHeader(http.StatusServiceUnavailable)
			},
		})
		defer cleanup()
		if got := detectGemini(context.Background(), env); got.Reason != "bot_detected" {
			t.Fatalf("root http_error overwrote app bot_detected: %+v", got)
		}
	})
}

func TestGeminiEarlyStopDoesNotWaitForSlowSecondaryPage(t *testing.T) {
	slowStarted := make(chan struct{})
	env, cleanup := geminiTestEnv(t, geminiTestRoutes{
		landing:  "IT",
		policies: policiesBody("ITA"),
		gemini: func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/app" {
				_, _ = io.WriteString(w, geminiShellDoc("ITA", "false", "false"))
				return
			}
			close(slowStarted)
			select {
			case <-r.Context().Done():
			case <-time.After(5 * time.Second):
				t.Errorf("root page was not canceled after grace window")
			}
		},
	})
	defer cleanup()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	start := time.Now()
	got := detectGemini(ctx, env)
	if got.Status != StatusUnlocked || got.Region != "ITA" {
		t.Fatalf("unexpected result: %+v", got)
	}
	if elapsed := time.Since(start); elapsed > 2800*time.Millisecond {
		t.Fatalf("took %v; grace window should bound slow secondary page", elapsed)
	}
	select {
	case <-slowStarted:
	case <-time.After(300 * time.Millisecond): // 次页可能在拨号前即被波内取消
	}
	if !strings.Contains(got.Evidence, "root:skipped") {
		t.Fatalf("canceled secondary page should be skipped in diag: %s", got.Evidence)
	}
}

func TestGeminiGraceWindowWaitsForSlowerAppBlock(t *testing.T) {
	env, cleanup := geminiTestEnv(t, geminiTestRoutes{
		landing:  "US",
		policies: policiesBody("USA"),
		gemini: func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/app" {
				select {
				case <-time.After(600 * time.Millisecond):
				case <-r.Context().Done():
					return
				}
				_, _ = io.WriteString(w, geminiTestDoc("<h1>Gemini isn't available in your country.</h1>"))
				return
			}
			_, _ = io.WriteString(w, geminiShellDoc("USA", "true", "true"))
		},
	})
	defer cleanup()
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	got := detectGemini(ctx, env)
	if got.Status != StatusLocked || got.Reason != "policy_region_blocked" {
		t.Fatalf("grace window should allow slower /app block to win, got %+v", got)
	}
}

func TestGoogleCountryEvidenceSingleflightRetryAndAmbiguity(t *testing.T) {
	t.Run("concurrent callers share one request and failure is not sticky", func(t *testing.T) {
		var calls atomic.Int32
		var failFirst atomic.Bool
		failFirst.Store(true)
		env, cleanup := geminiTestEnv(t, geminiTestRoutes{
			policies: func(w http.ResponseWriter, r *http.Request) {
				n := calls.Add(1)
				if failFirst.Load() {
					w.WriteHeader(http.StatusBadGateway)
					return
				}
				_, _ = io.WriteString(w, `[null,2,1,200,"DEU"]`)
				_ = n
			},
		})
		defer cleanup()
		if _, err := env.getGoogleCountryEvidence(context.Background()); err == nil {
			t.Fatal("first 502 should fail")
		}
		failFirst.Store(false)
		var wg sync.WaitGroup
		res := make([]googleGeoEvidence, 6)
		for i := range res {
			wg.Add(1)
			go func(idx int) {
				defer wg.Done()
				ev, err := env.getGoogleCountryEvidence(ctxWithTimeout(t, time.Second))
				if err != nil {
					t.Errorf("caller %d: %v", idx, err)
				}
				res[idx] = ev
			}(i)
		}
		wg.Wait()
		if calls.Load() != 2 {
			t.Fatalf("want 2 HTTP calls total (1 failed + 1 shared success), got %d", calls.Load())
		}
		for _, ev := range res {
			if ev.alpha2 != "DE" || ev.alpha3 != "DEU" || ev.matches != 1 || ev.distinct != 1 {
				t.Fatalf("unexpected cached evidence: %+v", ev)
			}
		}
		if ev, err := env.getGoogleCountryEvidence(context.Background()); err != nil || ev.alpha2 != "DE" || calls.Load() != 2 {
			t.Fatalf("cached read should not refetch: %+v err=%v calls=%d", ev, err, calls.Load())
		}
	})

	t.Run("multiple distinct valid codes are not trusted", func(t *testing.T) {
		env, cleanup := geminiTestEnv(t, geminiTestRoutes{
			policies: func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.WriteString(w, `[2,1,200,"USA"][2,1,200,"CHN"]`)
			},
		})
		defer cleanup()
		ev, err := env.getGoogleCountryEvidence(context.Background())
		if err == nil || ev.alpha2 != "" || ev.distinct != 2 {
			t.Fatalf("ambiguous policies body must not trust first code: %+v err=%v", ev, err)
		}
	})

	t.Run("strict alpha conversion rejects fuzzy aliases and placeholders", func(t *testing.T) {
		for in, want := range map[string]string{
			"USA": "US", "DEU": "DE", "HKG": "HK", "TWN": "TW",
			"UK": "", "XX": "", "ZZZ": "", "None": "",
		} {
			if got := alpha3ToAlpha2(in); got != want {
				t.Fatalf("alpha3ToAlpha2(%q)=%q want %q", in, got, want)
			}
		}
		for _, bad := range []string{"UK", "JA", "EN", "ZH", "EU", "XX", "AN", "SU"} {
			if validISOAlpha2(bad) {
				t.Fatalf("validISOAlpha2(%q) should be false", bad)
			}
		}
		for _, good := range []string{"US", "GB", "JP", "TW", "HK", "XK"} {
			if !validISOAlpha2(good) {
				t.Fatalf("validISOAlpha2(%q) should be true", good)
			}
		}
	})
}

func ctxWithTimeout(t *testing.T, d time.Duration) context.Context {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), d)
	t.Cleanup(cancel)
	return ctx
}

func TestGeminiMatchingSupportedMainRegionUsesNoExtraCrossRequests(t *testing.T) {
	var crossCalls atomic.Int32
	count := func(w http.ResponseWriter, r *http.Request) {
		crossCalls.Add(1)
		_, _ = io.WriteString(w, `[2,1,200,"TWN"]`)
	}
	env, cleanup := geminiTestEnv(t, geminiTestRoutes{
		landing:  "TW",
		policies: count,
		trace:    count,
		gemini: func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.WriteString(w, geminiShellDoc("TWN", "false", "false"))
		},
	})
	defer cleanup()
	got := detectGemini(context.Background(), env)
	if got.Status != StatusUnlocked || got.Region != "TWN" || got.Reason != "gemini_region_ok" {
		t.Fatalf("unexpected fast-path result: %+v", got)
	}
	if n := crossCalls.Load(); n != 0 {
		t.Fatalf("matching supported main region should not fire cross requests, got %d", n)
	}
}
