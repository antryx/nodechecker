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
	"testing"
	"time"
)

func netflixTestTitleHTML(id string) string {
	return `<html><head><meta property="og:title" content="Show ` + id + `"><meta property="og:url" content="https://www.netflix.com/title/` + id + `"></head><body><main>` + id + `</main></body></html>`
}

func netflixTestEnv(t *testing.T, handler http.HandlerFunc) (*SharedEnv, func()) {
	t.Helper()
	srv := httptest.NewTLSServer(handler)
	tr := srv.Client().Transport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} // 本地测试服务器模拟 www.netflix.com 等多个主机名
	tr.DialContext = redirectToLocalServer(srv)
	return &SharedEnv{BaseTransport: tr}, func() {
		tr.CloseIdleConnections()
		srv.Close()
	}
}

func TestNetflixSoftUnavailable200WithRealOGTitleIsNotFullUnlock(t *testing.T) {
	softUnavailable := func(id string) string {
		return `<html><head><title>` + id + ` | Netflix</title>` +
			`<meta property="og:title" content="Licensed Show ` + id + `">` +
			`<meta property="og:url" content="https://www.netflix.com/title/` + id + `">` +
			`</head><body><div class="jawbone">Watch trailers &amp; learn more.</div>` +
			strings.Repeat(" ", 377107-len(id)) +
			`<h1>Oh no!</h1><p>This title currently isn’t available to watch in your country.</p></body></html>`
	}
	var ownedCalls atomic.Int32
	env, cleanup := netflixTestEnv(t, func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimPrefix(r.URL.Path, "/title/")
		switch id {
		case "70143836", "81280792", "80027042":
			_, _ = io.WriteString(w, softUnavailable(id))
		default:
			ownedCalls.Add(1)
			_, _ = io.WriteString(w, netflixTestTitleHTML(id))
		}
	})
	defer cleanup()
	got := detectNetflix(context.Background(), env)
	if got.Status != StatusUnlocked || got.Note != "仅自制" || got.Reason != "netflix_originals_only" {
		t.Fatalf("soft-unavailable licensed pages must not count as full unlock: %+v", got)
	}
	if strings.Contains(got.Evidence, "=ok_") && !strings.Contains(got.Evidence, "80197526=ok_") && !strings.Contains(got.Evidence, "80018499=ok_") && !strings.Contains(got.Evidence, "81040344=ok_") {
		t.Fatalf("licensed probe unexpectedly ok: %s", got.Evidence)
	}
	if ownedCalls.Load() == 0 {
		t.Fatal("owned wave was not consulted")
	}
}

func TestNetflixRejectsGenericTitleUnboundIDAndUpcoming(t *testing.T) {
	cases := []struct {
		name     string
		body     string
		wantCode string
	}{
		{
			name:     "generic og title with requested id in body",
			body:     `<head><meta property="og:title" content="Netflix"><meta property="og:url" content="https://www.netflix.com/title/70143836"></head><body>70143836</body></html>`,
			wantCode: "generic_meta",
		},
		{
			name:     "other show og url while requested id only in recommendations",
			body:     `<head><meta property="og:title" content="Ozark"><meta property="og:url" content="https://www.netflix.com/title/80057281"></head><body>{"moreLikeThis":[70143836]}</body></html>`,
			wantCode: "id_unbound",
		},
		{
			name:     "upcoming remind me page is not playable catalog",
			body:     `<head><meta property="og:title" content="Future Show"><meta property="og:url" content="https://www.netflix.com/title/70143836"></head><body><button data-uia="remind-me-button">Remind Me</button></body></html>`,
			wantCode: "remind_me",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env, cleanup := netflixTestEnv(t, func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.WriteString(w, tc.body)
			})
			defer cleanup()
			got := detectNetflix(context.Background(), env)
			if got.Status != StatusError {
				t.Fatalf("must not unlock: %+v", got)
			}
			if got.Err == nil || !strings.Contains(got.Err.Error(), "70143836="+tc.wantCode+".") {
				t.Fatalf("want 70143836=%s, got %v", tc.wantCode, got.Err)
			}
		})
	}
}

func TestNetflixMetaAttrOrderAndOhNoInsideDescription(t *testing.T) {
	for _, tc := range []struct {
		name string
		head string
	}{
		{
			name: "single quotes reversed attrs canonical binding",
			head: `<meta content='Breaking &amp; Bad' property='og:title'><link href='https://www.netflix.com/tw-en/title/70143836' rel='canonical'>`,
		},
		{
			name: "colloquial oh no inside og description",
			head: `<meta property="og:title" content="Comedy Show"><meta name="description" property="og:description" content="Oh no! Things go sideways."><meta property="og:url" content="https://www.netflix.com/title/70143836">`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var otherCalls atomic.Int32
			env, cleanup := netflixTestEnv(t, func(w http.ResponseWriter, r *http.Request) {
				if !strings.HasSuffix(r.URL.Path, "/70143836") {
					otherCalls.Add(1)
					select {
					case <-r.Context().Done():
					case <-time.After(3 * time.Second):
					}
					return
				}
				w.Header().Set("X-Originating-Url", "https://www.netflix.com/tw-en/title/70143836")
				_, _ = io.WriteString(w, `<html><head>`+tc.head+`</head><body><div data-uia="episodes">S1</div></body></html>`)
			})
			defer cleanup()
			got := detectNetflix(context.Background(), env)
			if got.Status != StatusUnlocked || got.Note != "" || got.Region != "TW" {
				t.Fatalf("valid bound head rejected: %+v", got)
			}
			if otherCalls.Load() > 3 {
				t.Fatalf("owned wave should not run after licensed hit: %d", otherCalls.Load())
			}
		})
	}
}

func TestNetflixStreamEarlyStopPositiveAndNegative(t *testing.T) {
	for _, tc := range []struct {
		name       string
		negative   bool
		wantStatus int
		wantCode   string
	}{
		{"complete positive page stops without trailing megabytes", false, 200, "ok_strong"},
		{"body oh no stops before slow trailer", true, 404, "oh_no"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			release := make(chan struct{})
			defer close(release)
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(http.StatusOK)
				fl, _ := w.(http.Flusher)
				var head string
				target := minNetflixPositiveScan + 4096
				if tc.negative {
					target = 400 * 1024
					head = `<head><meta property="og:title" content="Show"><meta property="og:url" content="https://www.netflix.com/title/70143836"></head><body>`
				} else {
					head = `<head><meta property="og:title" content="Show"><meta property="og:url" content="https://www.netflix.com/title/70143836"></head><body><div data-uia="episodes">S1</div>`
				}
				_, _ = io.WriteString(w, head)
				if tc.negative {
					_, _ = io.WriteString(w, strings.Repeat("x", target-len(head)-7)+"Oh no!")
				} else {
					_, _ = io.WriteString(w, strings.Repeat("x", target-len(head))+"</body></html>")
				}
				if fl != nil {
					fl.Flush()
				}
				select {
				case <-r.Context().Done():
				case <-release:
				case <-time.After(4 * time.Second):
					t.Errorf("reader did not stop early")
				}
			}))
			defer srv.Close()
			tr := srv.Client().Transport.(*http.Transport).Clone()
			tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
			tr.DialContext = redirectToLocalServer(srv)
			defer tr.CloseIdleConnections()
			ctx, cancel := context.WithTimeout(context.Background(), 2500*time.Millisecond)
			defer cancel()
			start := time.Now()
			p := probeNetflixTitle(ctx, &http.Client{Transport: tr}, netflixTitleSpec{id: "70143836", kind: netflixLicensedTitle})
			if p.status != tc.wantStatus || p.code != tc.wantCode || p.err != nil {
				t.Fatalf("got status=%d code=%s err=%v; want %d %s", p.status, p.code, p.err, tc.wantStatus, tc.wantCode)
			}
			if time.Since(start) > 2*time.Second {
				t.Fatalf("early stop took too long: %v", time.Since(start))
			}
		})
	}
}

func TestNetflixMidStreamResetKeepsConclusiveMarker(t *testing.T) {
	for _, tc := range []struct {
		name       string
		payload    string
		wantStatus int
		wantCode   string
	}{
		{"nsez 403 before reset", `<html><head></head><body>nsez-403`, http.StatusForbidden, "nsez_403"},
		{"country unavailable before reset", `<html><head></head><body>Oh no! This title currently isn't available to watch in your country.`, http.StatusNotFound, "country_unavailable"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				hj, ok := w.(http.Hijacker)
				if !ok {
					t.Fatal("hijack unsupported")
				}
				conn, rw, err := hj.Hijack()
				if err != nil {
					return
				}
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
				// 声明远大于实际正文的 Content-Length，写完含确证标记的一段后直接断流。
				_, _ = fmt.Fprintf(rw, "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: %d\r\n\r\n%s", len(tc.payload)+100_000, tc.payload)
				_ = rw.Flush()
			}))
			defer srv.Close()
			tr := srv.Client().Transport.(*http.Transport).Clone()
			tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
			tr.DialContext = redirectToLocalServer(srv)
			defer tr.CloseIdleConnections()
			p := probeNetflixTitle(context.Background(), &http.Client{Transport: tr}, netflixTitleSpec{id: "70143836", kind: netflixLicensedTitle})
			if p.status != tc.wantStatus || p.code != tc.wantCode || p.err != nil {
				t.Fatalf("conclusive marker lost on reset: %+v", p)
			}
		})
	}
}

func TestNetflixRegionPrecedenceAndValidation(t *testing.T) {
	cases := []struct {
		name        string
		originating string
		bodySuffix  string
		wantRegion  string
		wantSource  string
	}{
		{
			name:        "requestCountry beats ambiguous es path",
			originating: "https://www.netflix.com/es/title/70143836",
			bodySuffix:  `<script>{"requestCountry":{"id":"TW","countryName":"Taiwan"}}</script>`,
			wantRegion:  "TW", wantSource: "netflix_request_country",
		},
		{
			name:       "id countryName pair when no locale",
			bodySuffix: `<script>{"id":"DE","countryName":"Germany"}</script>`,
			wantRegion: "DE", wantSource: "netflix_country_name",
		},
		{
			name:        "originating url when body has no request geo",
			originating: "https://www.netflix.com/fi-en/title/70143836",
			bodySuffix:  `<script>{"countryName":"unpaired"}</script>`,
			wantRegion:  "FI", wantSource: "netflix_originating_url",
		},
		{
			name:        "language ja path and JA id are not fabricated as JM",
			originating: "https://www.netflix.com/ja/title/70143836",
			bodySuffix:  `<script>{"requestCountry":{"id":"JA"}}</script>`,
			wantRegion:  "", wantSource: "",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env, cleanup := netflixTestEnv(t, func(w http.ResponseWriter, r *http.Request) {
				if tc.originating != "" {
					w.Header().Set("X-Originating-Url", tc.originating)
				}
				id := strings.TrimPrefix(r.URL.Path, "/title/")
				_, _ = io.WriteString(w, strings.Replace(netflixTestTitleHTML(id), "</body>", tc.bodySuffix+"</body>", 1))
			})
			defer cleanup()
			got := detectNetflix(context.Background(), env)
			if got.Status != StatusUnlocked {
				t.Fatalf("expected unlock: %+v", got)
			}
			if got.Region != tc.wantRegion || got.RegionSource != tc.wantSource {
				t.Fatalf("region=%q source=%q evidence=%q; want %q/%q", got.Region, got.RegionSource, got.Evidence, tc.wantRegion, tc.wantSource)
			}
			if tc.wantSource != "" && !strings.Contains(got.Evidence, "70143836=ok_") {
				t.Fatalf("missing probe token: %s", got.Evidence)
			}
		})
	}
}

func TestNetflixSameHostRedirectLocaleAndOwnedSkip(t *testing.T) {
	var ownedCalls atomic.Int32
	env, cleanup := netflixTestEnv(t, func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimPrefix(r.URL.Path, "/title/")
		if id == "70143836" && r.URL.Path == "/title/70143836" {
			http.Redirect(w, r, "https://www.netflix.com/it-en/title/70143836", http.StatusMovedPermanently)
			return
		}
		if id == "80197526" || id == "80018499" || id == "81040344" {
			ownedCalls.Add(1)
		}
		if strings.Contains(r.URL.Path, "70143836") {
			_, _ = io.WriteString(w, netflixTestTitleHTML("70143836"))
			return
		}
		_, _ = io.WriteString(w, netflixTestTitleHTML(id))
	})
	defer cleanup()
	got := detectNetflix(context.Background(), env)
	if got.Status != StatusUnlocked || got.Note != "" || got.Region != "IT" {
		t.Fatalf("same-host locale redirect lost: %+v", got)
	}
	if n := ownedCalls.Load(); n != 0 {
		t.Fatalf("owned pool must not be probed after full unlock: %d", n)
	}
}

func TestNetflixSummaryErrorKeepsTransientRetryWithoutLeakingRawError(t *testing.T) {
	secretURL := "https://proxy-secret.invalid:443"
	transportErr := fmt.Errorf("dial %s: %w", secretURL, io.ErrUnexpectedEOF)
	tr := &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) {
		return nil, transportErr
	}}
	got := detectNetflix(context.Background(), &SharedEnv{BaseTransport: tr})
	if got.Status != StatusError || got.Reason != "request_error" {
		t.Fatalf("want StatusError/request_error, got %+v", got)
	}
	if !errors.Is(got.Err, io.ErrUnexpectedEOF) || !isTransientNetError(got.Err) {
		t.Fatalf("transient cause lost for retry: %v", got.Err)
	}
	msg := got.Err.Error()
	if strings.Contains(msg, secretURL) || strings.Contains(msg, "unexpected EOF") {
		t.Fatalf("summary error leaked raw transport text: %s", msg)
	}
	if !strings.Contains(msg, "70143836=read_error.") && !strings.Contains(msg, "70143836=neterr.") {
		t.Fatalf("summary error missing fixed token: %s", msg)
	}
}

func TestNetflixWaveCanceledSiblingsAreSkippedNotNetErr(t *testing.T) {
	started := make(chan string, 2)
	env, cleanup := netflixTestEnv(t, func(w http.ResponseWriter, r *http.Request) {
		id := strings.TrimPrefix(r.URL.Path, "/title/")
		if id == "81040344" {
			for range 2 {
				select {
				case <-started:
				case <-time.After(1500 * time.Millisecond):
				}
			}
			w.Header().Set("X-Originating-Url", "https://www.netflix.com/us-en/title/81040344")
			_, _ = io.WriteString(w, `<html><head><meta property="og:title" content="Squid Game"><meta property="og:url" content="https://www.netflix.com/title/81040344"></head><body><div data-uia="episodes">S1</div></body></html>`)
			return
		}
		started <- id
		// 慢兄弟保持无结论响应，直至 wave cancel 断开客户端连接（或兜底超时）。
		w.WriteHeader(http.StatusOK)
		if fl, ok := w.(http.Flusher); ok {
			fl.Flush()
		}
		select {
		case <-r.Context().Done():
		case <-time.After(1500 * time.Millisecond):
		}
	})
	defer cleanup()
	pool := []netflixTitleSpec{
		{id: "80018499", label: "slow sibling", kind: netflixOwnedTitle},
		{id: "81040344", label: "Squid Game", kind: netflixOwnedTitle},
		{id: "80197526", label: "slow sibling 2", kind: netflixOwnedTitle},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	probes := probeNetflixWave(ctx, env, pool)
	for _, p := range probes {
		if p.spec.id == "81040344" {
			if p.status != http.StatusOK || p.err != nil {
				t.Fatalf("winner failed: %+v", p)
			}
			continue
		}
		if p.code != "skipped" || p.err != nil {
			t.Fatalf("canceled sibling %s must be skipped without error, got code=%s err=%v", p.spec.id, p.code, p.err)
		}
	}
	if reason, cause := netflixUncertainReason(probes); reason != "insufficient_evidence" || cause != nil {
		t.Fatalf("skipped siblings must not produce request_error: %s %v", reason, cause)
	}
}

func TestNetflixUncertainReasonPrefersRetryableNetworkError(t *testing.T) {
	permanent := errors.New("connection refused")
	probes := []netflixTitleProbe{
		{code: "read_error", err: permanent},
		{code: "neterr", err: io.ErrUnexpectedEOF},
	}
	reason, cause := netflixUncertainReason(probes)
	if reason != "request_error" || !errors.Is(cause, io.ErrUnexpectedEOF) || errors.Is(cause, permanent) {
		t.Fatalf("first permanent error hid a retryable sibling: reason=%q cause=%v", reason, cause)
	}

	reason, cause = netflixUncertainReason(probes[:1])
	if reason != "request_error" || !errors.Is(cause, permanent) {
		t.Fatalf("permanent-only fallback changed: reason=%q cause=%v", reason, cause)
	}
}

func TestNetflix403ReadsPastHeadForSplitMarker(t *testing.T) {
	env, cleanup := netflixTestEnv(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, "<html><head></head>")
		w.(http.Flusher).Flush()
		time.Sleep(50 * time.Millisecond)
		_, _ = io.WriteString(w, "<body>nsez-403</body></html>")
	})
	defer cleanup()
	p := probeNetflixTitle(context.Background(), env.NewClient(3), netflixTitleSpec{id: "70143836"})
	if p.code != "nsez_403" || p.status != http.StatusForbidden {
		t.Fatalf("split marker missed: %+v", p)
	}
}

func TestNetflixHTTPErrorStatusPrecedesBodyMarkers(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		body   string
		code   string
	}{
		{name: "rate limit beats Netflix marker", status: http.StatusTooManyRequests, body: "nsez-403 cf_chl", code: "rate_limited"},
		{name: "server error beats challenge", status: http.StatusInternalServerError, body: "Just a moment... cf_chl", code: "http_500"},
		{name: "allowed forbidden status still reads challenge", status: http.StatusForbidden, body: "Just a moment... cf_chl", code: "challenge"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			env, cleanup := netflixTestEnv(t, func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(tc.status)
				_, _ = io.WriteString(w, tc.body)
			})
			defer cleanup()
			got := probeNetflixTitle(context.Background(), env.NewClient(3), netflixTitleSpec{id: "70143836", kind: netflixLicensedTitle})
			if got.code != tc.code {
				t.Fatalf("got code=%q status=%d err=%v, want %q", got.code, got.status, got.err, tc.code)
			}
		})
	}
}

func TestNetflixForeignRedirectDiagnostic(t *testing.T) {
	env, cleanup := netflixTestEnv(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://outside.example/landing", http.StatusFound)
	})
	defer cleanup()
	got := detectNetflix(context.Background(), env)
	if got.Status != StatusError || got.Reason != "foreign_redirect" {
		t.Fatalf("foreign redirect must be diagnosed without following it: %+v", got)
	}
}
