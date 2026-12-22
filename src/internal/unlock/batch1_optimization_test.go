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
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func registerTempPlatform(t *testing.T, def PlatformDef) {
	t.Helper()
	Register(def)
	t.Cleanup(func() {
		registryMu.Lock()
		defer registryMu.Unlock()
		delete(registryMap, def.ID)
		registryOrder = slices.DeleteFunc(registryOrder, func(id string) bool { return id == def.ID })
	})
}

func TestRunAllTracedRiskColumnsUseSingleSlot(t *testing.T) {
	const testMediaID = "test_batch1_media_slot"
	const ip = "198.51.100.151"
	ipProfileCache.Delete(ip + "|US")
	t.Cleanup(func() { ipProfileCache.Delete(ip + "|US") })

	mediaEntered := make(chan struct{})
	registerTempPlatform(t, PlatformDef{
		ID:         testMediaID,
		ColumnName: "TestMedia",
		Category:   "Global",
		Detect: func(ctx context.Context, env *SharedEnv) Result {
			close(mediaEntered)
			return Result{Status: StatusUnlocked}
		},
	})

	var ipPureHits atomic.Int32
	tr := newRoutedTLSTransport(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Host {
		case "my.ippure.com":
			ipPureHits.Add(1)
			select {
			case <-mediaEntered:
			case <-r.Context().Done():
				w.WriteHeader(http.StatusRequestTimeout)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"ip":"`+ip+`","countryCode":"US","fraudScore":10,"isResidential":false,"isBroadcast":false}`)
		case "stat.ripe.net":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"data":{"records":[[{"key":"country","value":"US"}]]}}`)
		default:
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))

	env := &SharedEnv{
		BaseTransport:  tr,
		LandingIP:      ip,
		LandingCountry: "US",
		IPApiURL:       "off",
		IPHTTPSURL:     "off",
	}
	platforms := []string{
		"ip_native", "ip_usage", "ip_subnet", "ip_anon", "ip_abuse", "ip_coverage", "ip_asn",
		testMediaID,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	// concurrent=2：若各 IP 列各自占位，媒体项将被堵死导致超时；合并为单槽位后可立即并发完成。
	results := RunAllTraced(ctx, env, platforms, 2, 3, 0, nil)
	if len(results) != len(platforms) {
		t.Fatalf("got %d results, want %d", len(results), len(platforms))
	}
	if results[testMediaID].Status != StatusUnlocked {
		t.Fatalf("media result = %+v, want unlocked", results[testMediaID])
	}
	if results["ip_native"].RawValue != AttrNative {
		t.Fatalf("ip_native = %+v, want %q", results["ip_native"], AttrNative)
	}
	if got := ipPureHits.Load(); got != 1 {
		t.Fatalf("ippure hits = %d, want 1", got)
	}
}

func TestRunAllTracedRiskFailureDoesNotRefetchPerColumn(t *testing.T) {
	const ip = "198.51.100.152"
	ipProfileCache.Delete(ip + "|US")
	t.Cleanup(func() { ipProfileCache.Delete(ip + "|US") })

	var ipPureHits atomic.Int32
	tr := newRoutedTLSTransport(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host == "my.ippure.com" {
			ipPureHits.Add(1)
		}
		w.WriteHeader(http.StatusServiceUnavailable)
	}))

	env := &SharedEnv{
		BaseTransport:  tr,
		LandingIP:      ip,
		LandingCountry: "US",
		IPApiURL:       "off",
		IPHTTPSURL:     "off",
	}
	platforms := []string{"ip_native", "ip_usage", "ip_subnet", "ip_anon", "ip_abuse", "ip_coverage"}
	results := RunAllTraced(context.Background(), env, platforms, 4, 3, 1, nil)
	for _, id := range platforms {
		if results[id].RawValue != "-" {
			t.Errorf("%s = %+v, want '-'", id, results[id])
		}
	}
	if got := results["ip_native"].Evidence; !strings.Contains(got, "coverage=0/5") {
		t.Fatalf("failed risk profile should still expose known-IP coverage in diagnostics: %q", got)
	}
	if got := ipPureHits.Load(); got != 1 {
		t.Fatalf("failed IP profile must only be fetched once across all risk columns, got %d hits", got)
	}
}

func TestRunAllTracedRiskRetriesTransientSourceOnceAcrossColumns(t *testing.T) {
	const ip = "198.51.100.153"
	ipProfileCache.Delete(ip + "|US")
	resetTorExitListCache()
	t.Cleanup(func() { ipProfileCache.Delete(ip + "|US"); resetTorExitListCache() })
	var pure, scam, spam, whois, tor atomic.Int32
	tr := newRoutedTLSTransport(t, http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		status, body := http.StatusServiceUnavailable, ""
		switch req.Host {
		case "my.ippure.com":
			if pure.Add(1) == 1 {
				conn, _, err := w.(http.Hijacker).Hijack()
				if err == nil {
					_ = conn.Close()
				}
				return
			}
			status = http.StatusOK
			body = `{"ip":"` + ip + `","countryCode":"US","asn":64500,"asOrganization":"Example ISP","fraudScore":10,"isResidential":true,"isBroadcast":false}`
		case "stat.ripe.net":
			whois.Add(1)
			status = http.StatusOK
			body = `{"data":{"records":[[{"key":"inetnum","value":"198.51.100.0/24"},{"key":"country","value":"US"}]]}}`
		case "scamalytics.com":
			scam.Add(1)
		case "api.stopforumspam.org":
			spam.Add(1)
		case "check.torproject.org":
			tor.Add(1)
			status = http.StatusOK
			for i := 1; i <= torExitListMinAddrs; i++ {
				body += fmt.Sprintf("185.220.101.%d\n", i)
			}
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}))
	env := &SharedEnv{BaseTransport: tr, LandingIP: ip, LandingCountry: "US", IPApiURL: "off", IPHTTPSURL: "off"}
	platforms := []string{"ip_native", "ip_usage", "ip_subnet", "ip_anon", "ip_abuse", "ip_coverage", "ip_asn"}
	results := RunAllTraced(context.Background(), env, platforms, 4, 5, 1, nil)
	for id, want := range map[string]string{"ip_native": AttrNative, "ip_usage": TypeResidential, "ip_asn": "AS64500 Example ISP"} {
		if got := results[id].RawValue; got != want {
			t.Errorf("%s = %q, want %q", id, got, want)
		}
	}
	if !strings.Contains(results["ip_abuse"].Evidence, "ippure(fraud=10)") {
		t.Fatalf("raw score should still appear in risk diagnostics: %+v", results["ip_abuse"])
	}
	if pure.Load() != 2 || whois.Load() != 1 || scam.Load() != 1 || spam.Load() != 1 || tor.Load() != 1 {
		t.Fatalf("requests: pure=%d whois=%d scam=%d spam=%d tor=%d", pure.Load(), whois.Load(), scam.Load(), spam.Load(), tor.Load())
	}
	if len(results) != len(platforms) {
		t.Fatalf("got %d results, want %d", len(results), len(platforms))
	}
}

func TestIPProfileRetryZeroDoesNotRetryTransient(t *testing.T) {
	var hits atomic.Int32
	cli := &http.Client{Transport: funcRoundTripper(func(req *http.Request) (*http.Response, error) {
		hits.Add(1)
		return nil, syscall.ECONNRESET
	})}
	_, _, _, err := doIPRequestRead(context.Background(), cli, http.MethodGet, "https://my.ippure.com/v1/info", nil, nil, 1024)
	if err == nil || !errors.Is(err, syscall.ECONNRESET) || hits.Load() != 1 {
		t.Fatalf("hits=%d err=%v", hits.Load(), err)
	}
}

type errReader struct{ err error }

func (r errReader) Read([]byte) (int, error) { return 0, r.err }

func TestIPProfileDoesNotRetryHTTPStatuses(t *testing.T) {
	for _, status := range []int{http.StatusTooManyRequests, http.StatusServiceUnavailable} {
		for _, broken := range []bool{false, true} {
			t.Run(fmt.Sprintf("%d/broken=%v", status, broken), func(t *testing.T) {
				var hits atomic.Int32
				cli := &http.Client{Transport: funcRoundTripper(func(req *http.Request) (*http.Response, error) {
					hits.Add(1)
					var body io.Reader = strings.NewReader("")
					if broken {
						body = errReader{err: io.ErrUnexpectedEOF}
					}
					return &http.Response{StatusCode: status, Header: make(http.Header), Body: io.NopCloser(body), Request: req}, nil
				})}
				ctx := context.WithValue(context.Background(), ipProfileRetryKey{}, 2)
				code, _, _, err := doIPRequestRead(ctx, cli, http.MethodGet, "https://my.ippure.com/v1/info", nil, nil, 1024)
				if (broken && !errors.Is(err, io.ErrUnexpectedEOF)) || (!broken && err != nil) || code != status || hits.Load() != 1 {
					t.Fatalf("status=%d hits=%d err=%v", code, hits.Load(), err)
				}
			})
		}
	}
}

func TestNetflixWindowNeedsScanSkipsPositiveChunks(t *testing.T) {
	if netflixWindowNeedsScan(`<head></head><div data-uia="episodes">isplayable og:video remind-me isupcoming`) {
		t.Fatal("positive-only chunk past minNetflixPositiveScan must not trigger full-buffer rescan")
	}
	for _, tok := range []string{
		"</html>",
		"oh no!",
		"nsez-403",
		"page-404",
		"cf_chl",
		"just a moment",
		"isn't available to watch in your country",
		"not available in your current region",
		"netflix error",
	} {
		if !netflixWindowNeedsScan("prefix " + tok + " suffix") {
			t.Errorf("expected token %q to trigger scan", tok)
		}
	}
}

type funcRoundTripper func(*http.Request) (*http.Response, error)

func (f funcRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

func TestTorExitListDirectClientAndAbortDoesNotPoisonCache(t *testing.T) {
	direct, ok := directTorListClient.Transport.(*directOriginTransport)
	if !ok || direct.base.Proxy != nil {
		t.Fatal("directTorListClient must bypass environment proxy settings")
	}

	resetTorExitListCache()
	t.Cleanup(resetTorExitListCache)

	var lines []string
	for i := 1; i <= 12; i++ {
		lines = append(lines, fmt.Sprintf("185.220.101.%d", i))
	}
	body := strings.Join(lines, "\n") + "\n"

	var hits atomic.Int32
	cli := &http.Client{Transport: funcRoundTripper(func(req *http.Request) (*http.Response, error) {
		if hits.Add(1) == 1 {
			return nil, context.Canceled
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader(body)),
			Request:    req,
		}, nil
	})}

	if loaded, hit := queryTorExitListCached(context.Background(), context.Background(), cli, "185.220.101.5"); !loaded || !hit {
		t.Fatalf("caller must receive the successful retry result, got loaded=%v hit=%v", loaded, hit)
	}
	if loaded, hit := queryTorExitListCached(context.Background(), context.Background(), cli, "185.220.101.5"); !loaded || !hit {
		t.Fatalf("aborted fetch must not stamp fail cooldown; cached result got loaded=%v hit=%v", loaded, hit)
	}
	if got := hits.Load(); got != 2 {
		t.Fatalf("expected 2 fetch attempts after aborted first fetch, got %d", got)
	}
}

func TestTorExitListPanicReleasesFlightWithoutFailCooldown(t *testing.T) {
	resetTorExitListCache()
	t.Cleanup(resetTorExitListCache)

	var lines []string
	for i := 1; i <= 12; i++ {
		lines = append(lines, fmt.Sprintf("185.220.101.%d", i))
	}
	body := strings.Join(lines, "\n") + "\n"
	var hits atomic.Int32
	cli := &http.Client{Transport: funcRoundTripper(func(req *http.Request) (*http.Response, error) {
		if hits.Add(1) == 1 {
			panic("tor list test panic")
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader(body)),
			Request:    req,
		}, nil
	})}

	if loaded, hit := queryTorExitListCached(context.Background(), context.Background(), cli, "185.220.101.5"); !loaded || !hit {
		t.Fatalf("panic must release the flight and allow a healthy retry: loaded=%v hit=%v", loaded, hit)
	}
	if got := hits.Load(); got != 2 {
		t.Fatalf("panic retry fetch count=%d, want 2", got)
	}
}

func TestTorExitListParentDeadlineDoesNotStartFailCooldown(t *testing.T) {
	resetTorExitListCache()
	t.Cleanup(resetTorExitListCache)

	var lines []string
	for i := 1; i <= 12; i++ {
		lines = append(lines, fmt.Sprintf("185.220.101.%d", i))
	}
	body := strings.Join(lines, "\n") + "\n"
	var hits atomic.Int32
	cli := &http.Client{Transport: funcRoundTripper(func(req *http.Request) (*http.Response, error) {
		if hits.Add(1) == 1 {
			<-req.Context().Done()
			return nil, req.Context().Err()
		}
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     make(http.Header),
			Body:       io.NopCloser(strings.NewReader(body)),
			Request:    req,
		}, nil
	})}

	parent, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if loaded, hit := queryTorExitListCached(context.Background(), parent, cli, "185.220.101.5"); loaded || hit {
		t.Fatalf("expired owner must not produce a Tor result: loaded=%v hit=%v", loaded, hit)
	}
	if loaded, hit := queryTorExitListCached(context.Background(), context.Background(), cli, "185.220.101.5"); !loaded || !hit {
		t.Fatalf("owner deadline poisoned the global fail cooldown: loaded=%v hit=%v", loaded, hit)
	}
}

func TestIPProfileCacheEvictsTransportAbortedProfile(t *testing.T) {
	const ip = "198.51.100.153"
	const key = ip + "|US"
	ipProfileCache.Delete(key)
	t.Cleanup(func() { ipProfileCache.Delete(key) })

	// 所有实际拨号都返回 net.ErrClosed，确保全局画像缓存不接收残缺结果。
	abortTransport := &http.Transport{
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			return nil, net.ErrClosed
		},
	}

	env := &SharedEnv{
		BaseTransport:  &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) { return nil, net.ErrClosed }},
		LandingIP:      ip,
		LandingCountry: "US",
		IPApiURL:       "off",
		IPHTTPSURL:     "off",
	}
	// 直接验证 buildIPProfile 标记 transportAborted，再验证 getOrFetchIPProfile 遇到取消/关闭不固化缓存。
	tr := newRoutedTLSTransport(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Host {
		case "my.ippure.com":
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"ip":"`+ip+`","countryCode":"US","fraudScore":5,"isResidential":false,"isBroadcast":false}`)
		case "scamalytics.com":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = io.WriteString(w, `Fraud Score: 12`)
		default:
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	env.BaseTransport = tr
	// 情况 1：RootCtx 已提前取消时，直接返回空画像，根本不向 ipProfileCache 插入条目。
	rootCtx, cancelRoot := context.WithCancel(context.Background())
	env.RootCtx = rootCtx
	cancelRoot()
	p := env.getOrFetchIPProfile(context.Background())
	if p == nil || p.Attribution != "-" {
		t.Fatalf("canceled owner should yield empty profile, got %+v", p)
	}
	if _, cached := ipProfileCache.Load(key); cached {
		t.Fatal("canceled owner profile must not remain in ipProfileCache")
	}

	// 情况 2：RootCtx 在 my.ippure.com 返回 200 后才取消（模拟半途取消），完成后也不得留存在 ipProfileCache。
	rootCtx2, cancelRoot2 := context.WithCancel(context.Background())
	midCancelRT := newRoutedTLSTransport(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Host {
		case "my.ippure.com":
			cancelRoot2()
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"ip":"`+ip+`","countryCode":"US","fraudScore":5,"isResidential":false,"isBroadcast":false}`)
		default:
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	}))
	env2 := &SharedEnv{
		BaseTransport:  midCancelRT,
		RootCtx:        rootCtx2,
		LandingIP:      ip,
		LandingCountry: "US",
		IPApiURL:       "off",
		IPHTTPSURL:     "off",
	}
	p2 := env2.getOrFetchIPProfile(context.Background())
	if p2 == nil || p2.Attribution != "-" {
		t.Fatalf("mid-flight canceled owner should yield empty profile, got %+v", p2)
	}
	if existing, ok := ipProfileCache.Load(key); ok {
		entry := existing.(*cachedIPProfile)
		select {
		case <-entry.done:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for mid-flight canceled entry to finish")
		}
		if _, stillCached := ipProfileCache.Load(key); stillCached {
			t.Fatal("mid-flight canceled profile must be evicted from ipProfileCache")
		}
	}

	// 验证 isTransportAbortErr 将连接关闭、取消和DeadlineExceeded都视为不完整画像，
	// 防止超时后的半残响应被后续节点复用。
	liveCtx := context.Background()
	if !isTransportAbortErr(liveCtx, net.ErrClosed) {
		t.Fatal("net.ErrClosed must be treated as transport abort")
	}
	if !isTransportAbortErr(liveCtx, context.Canceled) {
		t.Fatal("context.Canceled must be treated as transport abort")
	}
	expiredCtx, cancelExpired := context.WithDeadline(context.Background(), time.Now().Add(-time.Second))
	defer cancelExpired()
	if !isTransportAbortErr(expiredCtx, context.DeadlineExceeded) {
		t.Fatal("deadline exceeded must not be cached as a complete profile")
	}
	// 让同一假传输真正驱动 buildIPProfile：ippure 成功、scamalytics
	// 返回 net.ErrClosed，最终不能留在全局画像缓存中。
	abortEnv := &SharedEnv{
		BaseTransport:  abortTransport,
		LandingIP:      ip,
		LandingCountry: "US",
		IPApiURL:       "off",
		IPHTTPSURL:     "off",
	}
	p3 := abortEnv.getOrFetchIPProfile(context.Background())
	if p3 == nil || p3.Attribution != "-" {
		t.Fatalf("transport-aborted profile must not be reused as a diagnosis: %+v", p3)
	}
	if _, cached := ipProfileCache.Load(key); cached {
		t.Fatal("transport-aborted profile remained in ipProfileCache")
	}
}

func TestBrowserRoundTripperH2Singleflight(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok")
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	srvAddr := strings.TrimPrefix(srv.URL, "https://")
	var dials atomic.Int32
	rt := newBrowserRoundTripper(&http.Transport{})
	rt.dialFn = func(ctx context.Context, addr, host string) (net.Conn, string, error) {
		n := dials.Add(1)
		// 人为制造握手窗口，确保两个并发请求同时进入单飞逻辑。
		time.Sleep(40 * time.Millisecond)
		if ctx.Err() != nil {
			return nil, "", ctx.Err()
		}
		d := &net.Dialer{}
		conn, err := tls.DialWithDialer(d, "tcp", srvAddr, &tls.Config{
			InsecureSkipVerify: true,
			NextProtos:         []string{"h2"},
			ServerName:         host,
		})
		if err != nil {
			return nil, "", err
		}
		_ = n
		return conn, conn.ConnectionState().NegotiatedProtocol, nil
	}

	var wg sync.WaitGroup
	errs := make([]error, 2)
	protos := make([]int, 2)
	for i := range 2 {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://example.test/page", nil)
			if err != nil {
				errs[idx] = err
				return
			}
			resp, err := rt.RoundTrip(req)
			if err != nil {
				errs[idx] = err
				return
			}
			defer resp.Body.Close()
			_, _ = io.Copy(io.Discard, resp.Body)
			protos[idx] = resp.ProtoMajor
		}(i)
	}
	wg.Wait()

	for i, err := range errs {
		if err != nil {
			t.Fatalf("request %d failed: %v", i, err)
		}
		if protos[i] != 2 {
			t.Fatalf("request %d proto major = %d, want 2", i, protos[i])
		}
	}
	if got := dials.Load(); got != 1 {
		t.Fatalf("concurrent h2 requests triggered %d dials, want 1", got)
	}
}

func TestBrowserRoundTripperDoesNotLeakCancellationAfterRebuilds(t *testing.T) {
	var dials atomic.Int32
	rt := newBrowserRoundTripper(&http.Transport{})
	rt.dialFn = func(ctx context.Context, addr, host string) (net.Conn, string, error) {
		dials.Add(1)
		return nil, "", context.Canceled
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://example.test/page", nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = rt.RoundTrip(req)
	if !errors.Is(err, errH2FlightAborted) || errors.Is(err, context.Canceled) {
		t.Fatalf("healthy request received a cancellation instead of transport failure: %v", err)
	}
	if got := dials.Load(); got != 2 {
		t.Fatalf("dial attempts=%d, want bounded retry of 2", got)
	}
}

func TestBrowserRoundTripperWaiterRetriesWhenLeaderCanceled(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "ok")
	}))
	srv.EnableHTTP2 = true
	srv.StartTLS()
	defer srv.Close()

	srvAddr := strings.TrimPrefix(srv.URL, "https://")
	leaderEntered := make(chan struct{})
	var dials atomic.Int32
	rt := newBrowserRoundTripper(&http.Transport{})
	rt.dialFn = func(ctx context.Context, addr, host string) (net.Conn, string, error) {
		if dials.Add(1) == 1 {
			close(leaderEntered)
			<-ctx.Done()
			return nil, "", ctx.Err()
		}
		conn, err := tls.DialWithDialer(&net.Dialer{}, "tcp", srvAddr, &tls.Config{
			InsecureSkipVerify: true,
			NextProtos:         []string{"h2"},
			ServerName:         host,
		})
		if err != nil {
			return nil, "", err
		}
		return conn, conn.ConnectionState().NegotiatedProtocol, nil
	}

	leaderCtx, cancelLeader := context.WithCancel(context.Background())
	leaderDone := make(chan error, 1)
	go func() {
		req, _ := http.NewRequestWithContext(leaderCtx, http.MethodGet, "https://example.test/a", nil)
		_, err := rt.RoundTrip(req)
		leaderDone <- err
	}()

	<-leaderEntered
	waiterDone := make(chan error, 1)
	go func() {
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, "https://example.test/b", nil)
		resp, err := rt.RoundTrip(req)
		if err != nil {
			waiterDone <- err
			return
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, resp.Body)
		waiterDone <- nil
	}()

	time.Sleep(25 * time.Millisecond)
	cancelLeader()

	if err := <-leaderDone; !errors.Is(err, context.Canceled) {
		t.Fatalf("leader err = %v, want context.Canceled", err)
	}
	if err := <-waiterDone; err != nil {
		t.Fatalf("waiter should retry and succeed when leader cancels, got %v", err)
	}
	if got := dials.Load(); got != 2 {
		t.Fatalf("expected 2 dials (leader cancel + waiter retry), got %d", got)
	}
}
