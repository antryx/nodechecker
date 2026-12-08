package unlock

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func localEnv(t *testing.T, status int, body string) (*SharedEnv, func()) {
	t.Helper()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(status); _, _ = w.Write([]byte(body)) }))
	tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", srv.Listener.Addr().String())
	}}
	return &SharedEnv{LandingCountry: "US", BaseTransport: tr}, func() { tr.CloseIdleConnections(); srv.Close() }
}
func TestChatGPTMobileHTTP429NotUnlocked(t *testing.T) {
	e, close := localEnv(t, 429, "rate limited")
	defer close()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second*5)
	defer cancel()
	for _, f := range []func(context.Context, *SharedEnv) Result{detectChatGPTAndroid, detectChatGPTIOS} {
		r := f(ctx, e)
		if r.Status != StatusError {
			t.Fatalf("429 reported as %+v", r)
		}
	}
}

func TestChatGPTMobileEvidence(t *testing.T) {
	tests := []struct {
		name string
		code int
		body string
		want Status
	}{
		{"incidental vpn", 200, `{"notice":"vpn settings are available"}`, StatusError},
		{"explicit vpn", 403, `{"error":"vpn_detected"}`, StatusLocked},
		{"unsupported country", 403, `{"error":"unsupported_country"}`, StatusLocked},
		{"isp restriction", 403, `{"error":"disallowed_isp"}`, StatusLocked},
		{"cloudflare challenge", 403, `<html>Just a moment... cf_chl</html>`, StatusError},
		{"ambiguous 403", 403, `Forbidden`, StatusError},
		{"rate limit", 429, `rate limited`, StatusError},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e, close := localEnv(t, tc.code, tc.body)
			defer close()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			for _, f := range []func(context.Context, *SharedEnv) Result{detectChatGPTAndroid, detectChatGPTIOS} {
				if r := f(ctx, e); r.Status != tc.want {
					t.Errorf("got %+v; want %v", r, tc.want)
				}
			}
		})
	}
}

func TestNetflixLateErrorAndTruncation(t *testing.T) {
	cases := []struct {
		name          string
		first, second string
		status        int
		want          Status
		note          string
	}{
		{"late non-original error and available second", strings.Repeat("x", 377107) + "Oh no!", netflixTestTitleHTML("__ID__"), 200, StatusUnlocked, ""},
		{"late errors on both", strings.Repeat("x", 377107) + "Oh no!", strings.Repeat("x", 400000) + "Oh no!", 200, StatusError, ""},
		{"truncated unknown", strings.Repeat("x", 2*1024*1024+1), "unknown", 200, StatusError, ""},
		{"empty body unknown", "", "unknown", 200, StatusError, ""},
		{"http 429 unknown", "rate limited", netflixTestTitleHTML("__ID__"), 429, StatusError, ""},
		{"normal available", netflixTestTitleHTML("__ID__"), netflixTestTitleHTML("__ID__"), 200, StatusUnlocked, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.WriteHeader(tc.status)
				id := strings.TrimPrefix(r.URL.Path, "/title/")
				tpl := tc.second
				if id == "70143836" {
					tpl = tc.first
				}
				_, _ = io.WriteString(w, strings.ReplaceAll(tpl, "__ID__", id))
			}))
			defer srv.Close()
			tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "tcp", srv.Listener.Addr().String())
			}}
			defer tr.CloseIdleConnections()
			env := &SharedEnv{BaseTransport: tr}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			r := detectNetflix(ctx, env)
			if r.Status != tc.want || r.Note != tc.note {
				t.Fatalf("got %+v; want status %v note %q", r, tc.want, tc.note)
			}
		})
	}
}

func TestClaudeChallengeUnknownAndBlocked(t *testing.T) {
	cases := []struct {
		name string
		code int
		body string
		want Status
	}{
		{"challenge forbidden", 403, "Just a moment... cf_chl", StatusError},
		{"challenge success code", 200, "Just a moment... cf_chl", StatusError},
		{"ambiguous forbidden", 403, "forbidden", StatusError},
		{"limited region", 200, "app-unavailable-in-region", StatusLocked},
		{"normal", 200, "<title>Claude</title><form>Sign in</form>", StatusUnlocked},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e, close := localEnv(t, tc.code, tc.body)
			defer close()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			r := detectClaude(ctx, e)
			if r.Status != tc.want {
				t.Fatalf("got %+v want %v", r, tc.want)
			}
			if tc.name == "challenge forbidden" && r.Reason != "challenge" {
				t.Fatalf("challenge reason missing: %+v", r)
			}
			if tc.name == "normal" && !strings.Contains(r.Evidence, "未验证登录和对话") {
				t.Fatalf("Claude evidence scope missing: %+v", r)
			}
		})
	}
}

func TestTikTokEvidenceAndChallenge(t *testing.T) {
	cases := []struct {
		name       string
		code       int
		body       string
		want       Status
		wantReason string
	}{
		{"bare json region is not structured evidence", 200, `{"region":"US"}`, StatusError, "insufficient_evidence"},
		{"no region", 200, `<html>no region</html>`, StatusError, "insufficient_evidence"},
		{"challenge region", 200, `<html><head><title>Just a moment...</title></head><body>cf_chl {"region":"US"}</body></html>`, StatusError, "challenge"},
		{"forbidden", 403, "Forbidden", StatusError, "forbidden_ambiguous"},
		{"bare json HK", 200, `{"region":"HK"}`, StatusError, "insufficient_evidence"},
		{"structured content US", 200, `<html><head><title>Explore | TikTok</title></head><body><script id="__UNIVERSAL_DATA_FOR_REHYDRATION__" type="application/json">{"__DEFAULT_SCOPE__":{"webapp.app-context":{"region":"US","botType":"others"},"webapp.explore":{"itemList":[{"id":"1"}]}}}</script></body></html>`, StatusUnlocked, "tiktok_region_ok"},
		{"app-context only soft shell", 200, `<html><head><title>TikTok</title></head><body><script id="__UNIVERSAL_DATA_FOR_REHYDRATION__" type="application/json">{"__DEFAULT_SCOPE__":{"webapp.app-context":{"region":"US","botType":"others"}}}</script></body></html>`, StatusError, "soft_block_shell"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e, close := localEnv(t, tc.code, tc.body)
			defer close()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			r := detectTikTok(ctx, e)
			if r.Status != tc.want || r.Reason != tc.wantReason {
				t.Fatalf("got status=%v reason=%q (%+v), want %v/%q", r.Status, r.Reason, r, tc.want, tc.wantReason)
			}
		})
	}
}

func TestTikTokLoginRedirectUnknown(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/explore" {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		_, _ = io.WriteString(w, `{"region":"IT"}`)
	}))
	defer srv.Close()
	tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", srv.Listener.Addr().String())
	}}
	defer tr.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	r := detectTikTok(ctx, &SharedEnv{BaseTransport: tr})
	if r.Status != StatusError || r.Reason != "login_wall" {
		t.Fatalf("login redirect got %+v", r)
	}
}

func TestChatGPTWebRequiresRestrictionEvidence(t *testing.T) {
	for _, tc := range []struct {
		name string
		code int
		body string
		want Status
	}{
		{"ambiguous 403", 403, "verification required", StatusError},
		{"challenge 403", 403, "Just a moment... cf_chl", StatusError},
		{"generic denial", 403, "request is not allowed", StatusError},
		{"explicit country block", 403, `{"error":"unsupported_country"}`, StatusLocked},
		{"rate limit", 429, "too many requests", StatusError},
		{"normal response", 200, `{"country":"US"}`, StatusUnlocked},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, close := localEnv(t, tc.code, tc.body)
			defer close()
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if r := detectChatGPTWeb(ctx, e); r.Status != tc.want {
				t.Fatalf("got %+v want %v", r, tc.want)
			}
		})
	}
}

func TestCustomRedirectClientsRespectContextTimeout(t *testing.T) {
	for name, fn := range map[string]func(context.Context, *SharedEnv) Result{
		"Gemini": detectGemini, "Spotify": detectSpotify,
		"BilibiliHK": detectBilibiliHKMCTW, "BilibiliTW": detectBilibiliTW,
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				writeSpotify := func() {
					switch {
					case r.Host == "spclient.wg.spotify.com":
						w.Header().Set("Content-Type", "application/json")
						_, _ = io.WriteString(w, `{"status":1,"country":"US"}`)
					case r.Host == "accounts.spotify.com":
						_, _ = io.WriteString(w, `<meta id="bootstrap-data" sp-bootstrap-data='{"geoLocationCountryCode":"US"}'>`)
					case r.URL.Path == "/premium/":
						w.Header().Set("Location", "https://www.spotify.com/us/premium")
						w.WriteHeader(http.StatusFound)
					default:
						_, _ = io.WriteString(w, `<html><head><title>Spotify Premium</title></head><body></body></html>`)
					}
				}
				if name == "Spotify" && r.Host == "www.spotify.com" && r.URL.Path != "/premium/" {
					// 仅首跳之后的同站第二跳立即返回，避免第二跳再睡 10.5s；首跳与 API/Accounts 均受慢路径与 ctx 控制。
					writeSpotify()
					return
				}
				if name == "BilibiliHK" || name == "BilibiliTW" {
					// 首波主 ep 的 season / spi / zone 走可取消 10.5s 慢路径；播放页、playurl 与后续波样本即时返回，
					// 既验证短 ctx 取消与无内层硬超时，又避免多波串行各睡 10.5s 超出 13s 外层预算。
					slow := r.URL.Path == "/x/frontend/finger/spi" || r.URL.Path == "/x/web-interface/zone" ||
						(r.URL.Path == "/pgc/view/web/season" && (r.URL.Query().Get("ep_id") == "183799" || r.URL.Query().Get("ep_id") == "268176"))
					if slow {
						select {
						case <-time.After(10500 * time.Millisecond):
							w.Header().Set("Content-Type", "application/json")
							_, _ = io.WriteString(w, `{"code":-404,"message":"啥都木有"}`)
						case <-r.Context().Done():
						}
						return
					}
					w.Header().Set("Content-Type", "application/json")
					_, _ = io.WriteString(w, `{"code":-404,"message":"啥都木有"}`)
					return
				}
				select {
				case <-time.After(10500 * time.Millisecond):
					if name == "Spotify" {
						writeSpotify()
					} else {
						w.WriteHeader(http.StatusOK)
					}
				case <-r.Context().Done():
				}
			}))
			defer srv.Close()
			tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "tcp", srv.Listener.Addr().String())
			}}
			defer tr.CloseIdleConnections()
			env := &SharedEnv{BaseTransport: tr}
			short, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
			start := time.Now()
			r := fn(short, env)
			cancel()
			if r.Status != StatusError || time.Since(start) > 2*time.Second {
				t.Fatalf("short context not respected: %+v", r)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 13*time.Second)
			defer cancel()
			start = time.Now()
			_ = fn(ctx, env)
			elapsed := time.Since(start)
			if elapsed < 10200*time.Millisecond || elapsed >= 13*time.Second {
				t.Fatalf("10s hard limit or context not respected: %v", elapsed)
			}
		})
	}
}

func TestAuditAmbiguousHTTPStatusIsNotLocked(t *testing.T) {
	for _, detect := range []func(context.Context, *SharedEnv) Result{
		detectBilibiliHKMCTW, detectYouTube, detectSpotify,
	} {
		env, close := localEnv(t, 429, "rate limited")
		got := detect(context.Background(), env)
		close()
		if got.Status != StatusError {
			t.Fatalf("429 reported as %+v", got)
		}
	}
}

func TestAuditDetectorPanicIsContained(t *testing.T) {
	def := PlatformDef{Detect: func(context.Context, *SharedEnv) Result { panic("test panic") }}
	got := detectSafely(context.Background(), def, nil, time.Second, 0)
	if got.Status != StatusError || got.Err == nil {
		t.Fatalf("panic reported as %+v", got)
	}
}
