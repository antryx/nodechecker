package unlock

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"syscall"
	"testing"
	"time"
)

func fixedBaselineRemoveIPCache(key string) {
	if old, ok := ipProfileCache.Load(key); ok && ipProfileCache.CompareAndDelete(key, old) {
		ipProfileCacheCount.Add(-1)
	}
}

func TestFixedBaselineUser01TruncatedIPProfileIsNotCached(t *testing.T) {
	const ip = "198.51.100.221"
	key := ipProfileCacheKey(ip, "US")
	fixedBaselineRemoveIPCache(key)
	t.Cleanup(func() { fixedBaselineRemoveIPCache(key) })

	tr := newRoutedTLSTransport(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Host {
		case "my.ippure.com":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"ip":"198.51.100.221","countryCode":"US","asn":64500,"asOrganization":"Example Org","fraudScore":10,"isBroadcast":true}`)
		case "ip-api.test":
			// The declared response is longer than the bytes actually sent.
			w.Header().Set("Content-Length", "1024")
			_, _ = io.WriteString(w, `{"status":"success","query":"198.51.100.221"`)
		default:
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	oldWHOIS, oldTor := directWHOISClient, directTorListClient
	directWHOISClient = &http.Client{Transport: tr}
	directTorListClient = &http.Client{Transport: tr}
	t.Cleanup(func() { directWHOISClient, directTorListClient = oldWHOIS, oldTor })

	env := &SharedEnv{
		BaseTransport:  tr,
		LandingIP:      ip,
		LandingCountry: "US",
		IPApiURL:       "https://ip-api.test/json",
		IPHTTPSURL:     "off",
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	profile := env.getOrFetchIPProfile(ctx)
	_, cached := ipProfileCache.Load(key)
	if cached {
		t.Fatalf("truncated IP-API response was cached as a complete profile: %+v", profile)
	}
	if profile != nil && cacheableIPProfile(profile) {
		t.Fatalf("partial profile must not be cacheable: %+v", profile)
	}
	if !isTransportAbortErr(ctx, io.ErrUnexpectedEOF) || !isTransportAbortErr(ctx, syscall.ECONNRESET) {
		t.Fatal("unexpected EOF and connection reset must mark an IP observation incomplete")
	}
}

func TestFixedBaselineUser02TruncatedTorListIsNotCached(t *testing.T) {
	resetTorExitListCache()
	t.Cleanup(resetTorExitListCache)

	var body strings.Builder
	for i := 0; i < 100000; i++ {
		_, _ = fmt.Fprintf(&body, "8.8.8.%d\n", i%250+1)
	}
	tr := newRoutedTLSTransport(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != "check.torproject.org" {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = io.WriteString(w, body.String())
	}))
	cli := &http.Client{Transport: tr}
	loaded, hit := queryTorExitListCached(context.Background(), context.Background(), cli, "9.9.9.9")
	if loaded || hit {
		t.Fatalf("over-limit truncated Tor list was accepted: loaded=%v hit=%v bodyBytes=%d", loaded, hit, body.Len())
	}
}

func TestFixedBaselineH04IncompleteSourceCannotEnterProcessCache(t *testing.T) {
	const ip = "8.8.4.4"
	key := ipProfileCacheKey(ip, "US")
	fixedBaselineRemoveIPCache(key)
	ripeKey := whoisCacheKey(ip)
	ripeWHOISCache.Delete(ripeKey)
	ripePrefixCache.Delete(ripeKey)
	resetTorExitListCache()
	t.Cleanup(func() {
		fixedBaselineRemoveIPCache(key)
		ripeWHOISCache.Delete(ripeKey)
		ripePrefixCache.Delete(ripeKey)
		resetTorExitListCache()
	})

	var torList strings.Builder
	for i := 1; i <= torExitListMinAddrs; i++ {
		_, _ = fmt.Fprintf(&torList, "1.1.1.%d\n", i)
	}
	tr := newRoutedTLSTransport(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Host {
		case "my.ippure.com":
			_, _ = io.WriteString(w, `{"ip":"8.8.4.4","countryCode":"US","asn":64500,"asOrganization":"Example","fraudScore":10,"isBroadcast":true}`)
		case "stat.ripe.net":
			w.WriteHeader(http.StatusServiceUnavailable)
		case "scamalytics.com":
			_, _ = io.WriteString(w, `{"score":"12"}`)
		case "api.stopforumspam.org":
			_, _ = io.WriteString(w, `{"success":1,"ip":{"value":"8.8.4.4","appears":0,"frequency":0}}`)
		case "check.torproject.org":
			_, _ = io.WriteString(w, torList.String())
		default:
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	env := &SharedEnv{BaseTransport: tr, LandingIP: ip, LandingCountry: "US", IPApiURL: "off", IPHTTPSURL: "off"}
	profile := env.getOrFetchIPProfile(context.Background())
	if profile == nil || !profile.incomplete {
		t.Fatalf("WHOIS failure was not marked incomplete: %+v", profile)
	}
	control := *profile
	control.incomplete = false
	control.transportAborted = false
	if !cacheableIPProfile(&control) {
		t.Fatalf("test fixture should be cacheable after clearing only the incomplete flag: %+v", &control)
	}
	if cacheableIPProfile(profile) {
		t.Fatalf("incomplete profile passed process-cache admission: %+v", profile)
	}
	if _, cached := ipProfileCache.Load(key); cached {
		t.Fatalf("incomplete profile was stored in the process cache")
	}
	// 同一个 SharedEnv 仍可复用这次诊断；只有跨节点的进程缓存被禁止。
	if again := env.getOrFetchIPProfile(context.Background()); again != profile {
		t.Fatalf("same-node incomplete diagnosis was not reused: first=%p again=%p", profile, again)
	}
}

func TestFixedBaselineUser03LargeOrdinaryDisneyPageIsNotChallenge(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = io.WriteString(w, strings.Repeat("normal Disney+ page content ", 4000)+"<script>cf_chl</script>")
	}))
	defer srv.Close()

	res := disneyDoOnce(context.Background(), srv.Client(), http.MethodGet, srv.URL, nil, nil, maxDisneyWebBody)
	if res.code == "challenge" {
		t.Fatalf("ordinary large 200 page containing cf_chl was classified as challenge: %+v", res)
	}
	if res.truncated {
		t.Fatalf("fixture should fit within the body limit: %+v", res)
	}
}
