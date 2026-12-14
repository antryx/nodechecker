package parser

import (
	"bufio"
	"context"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func testPinnedProxy(t *testing.T, proxy string, lookup proxyLookupFunc) *pinnedSubscriptionProxy {
	t.Helper()
	u, err := parseSubscriptionProxy(proxy)
	if err != nil {
		t.Fatal(err)
	}
	return &pinnedSubscriptionProxy{proxy: u, lookup: lookup}
}

func testTunnelProxy(t *testing.T, handler http.HandlerFunc) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			t.Errorf("expected CONNECT, got %s", r.Method)
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		conn, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
		inner, err := http.ReadRequest(rw.Reader)
		if err != nil {
			t.Error(err)
			return
		}
		inner.Header.Set("X-Test-Connect-Target", r.Host)
		inner.Header.Set("X-Test-Proxy-Auth", r.Header.Get("Proxy-Authorization"))
		rec := httptest.NewRecorder()
		handler(rec, inner)
		response := rec.Result()
		defer response.Body.Close()
		if err := response.Write(conn); err != nil {
			t.Error(err)
		}
	}))
}

func TestPinnedProxyChecksEveryDestinationAndPinsHTTP(t *testing.T) {
	var hits atomic.Int32
	proxy := testTunnelProxy(t, func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Header.Get("X-Test-Proxy-Auth") != "Basic dXNlcjpwdw==" || r.Header.Get("Proxy-Authorization") != "" {
			t.Errorf("proxy credentials not confined to CONNECT: %v", r.Header)
		}
		if r.Header.Get("X-Test-Connect-Target") != "8.8.8.8:80" || r.Host != "public.example" {
			t.Errorf("target not pinned or Host changed: target=%s Host=%s", r.Header.Get("X-Test-Connect-Target"), r.Host)
		}
		_, _ = io.WriteString(w, "ok")
	})
	defer proxy.Close()
	lookup := func(ctx context.Context, network, host string) ([]netip.Addr, error) {
		switch host {
		case "public.example":
			return []netip.Addr{netip.MustParseAddr("8.8.8.8")}, nil
		case "private.example":
			return []netip.Addr{netip.MustParseAddr("10.0.0.1")}, nil
		case "mixed.example":
			return []netip.Addr{netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("169.254.169.254")}, nil
		default:
			return nil, fmt.Errorf("unknown host")
		}
	}
	proxyURL := strings.Replace(proxy.URL, "http://", "http://user:pw@", 1)
	client := &http.Client{Transport: testPinnedProxy(t, proxyURL, lookup), Timeout: 2 * time.Second}
	resp, err := client.Get("http://public.example/sub")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	for _, target := range []string{"http://private.example/", "http://mixed.example/"} {
		if resp, err := client.Get(target); err == nil {
			resp.Body.Close()
			t.Fatalf("unsafe destination accepted: %s", target)
		}
	}
	if hits.Load() != 1 {
		t.Fatalf("unsafe target reached proxy: %d requests", hits.Load())
	}
}

func TestPinnedProxyChecksRedirectAndKeepsOriginalURL(t *testing.T) {
	var hits atomic.Int32
	proxy := testTunnelProxy(t, func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path == "/first" {
			w.Header().Set("Location", "/second")
		} else {
			w.Header().Set("Location", "http://private.example/secret")
		}
		w.WriteHeader(http.StatusFound)
	})
	defer proxy.Close()
	lookup := func(ctx context.Context, network, host string) ([]netip.Addr, error) {
		if host == "public.example" {
			return []netip.Addr{netip.MustParseAddr("8.8.4.4")}, nil
		}
		if host == "private.example" {
			return []netip.Addr{netip.MustParseAddr("192.168.1.10")}, nil
		}
		return nil, fmt.Errorf("relative redirect lost hostname: %s", host)
	}
	client := &http.Client{Transport: testPinnedProxy(t, proxy.URL, lookup), Timeout: 2 * time.Second}
	if resp, err := client.Get("http://public.example/first"); err == nil {
		resp.Body.Close()
		t.Fatal("redirect to private destination accepted")
	}
	if hits.Load() != 2 {
		t.Fatalf("expected 2 safe requests and no unsafe request, got %d", hits.Load())
	}
}

func TestPinnedProxyTLSHostAndHTTPSProxy(t *testing.T) {
	var observedSNI atomic.Value
	target := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		observedSNI.Store(r.TLS.ServerName)
		_, _ = io.WriteString(w, r.Host)
	}))
	defer target.Close()
	cert := target.Certificate()
	if len(cert.DNSNames) == 0 {
		t.Skip("test TLS certificate has no DNS name")
	}
	host := strings.Replace(cert.DNSNames[0], "*", "test", 1)
	proxy := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			t.Errorf("expected CONNECT, got %s", r.Method)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if r.Host != target.Listener.Addr().String() {
			t.Errorf("CONNECT not pinned to target: %s", r.Host)
		}
		upstream, err := net.Dial("tcp", r.Host)
		if err != nil {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		conn, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			upstream.Close()
			return
		}
		_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
		go func() { defer conn.Close(); defer upstream.Close(); _, _ = io.Copy(upstream, conn) }()
		_, _ = io.Copy(conn, upstream)
	}))
	defer proxy.Close()
	roots := x509.NewCertPool()
	roots.AddCert(target.Certificate())
	roots.AddCert(proxy.Certificate())
	lookup := func(ctx context.Context, network, gotHost string) ([]netip.Addr, error) {
		if gotHost != host {
			return nil, fmt.Errorf("unexpected DNS name %s", gotHost)
		}
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}
	rt := testPinnedProxy(t, proxy.URL, lookup)
	rt.roots = roots
	_, port, _ := net.SplitHostPort(target.Listener.Addr().String())
	client := &http.Client{Transport: rt, Timeout: 3 * time.Second}
	resp, err := client.Get("https://" + net.JoinHostPort(host, port) + "/sub")
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil || string(body) != net.JoinHostPort(host, port) || observedSNI.Load() != host {
		t.Fatalf("Host/SNI not preserved: body=%q sni=%v err=%v", body, observedSNI.Load(), err)
	}
}

func TestPinnedSOCKSProxyReceivesIPAddress(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	errCh := make(chan error, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			errCh <- err
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(3 * time.Second))
		var greeting [2]byte
		if _, err = io.ReadFull(c, greeting[:]); err != nil {
			errCh <- err
			return
		}
		methods := make([]byte, int(greeting[1]))
		if _, err = io.ReadFull(c, methods); err != nil {
			errCh <- err
			return
		}
		_, _ = c.Write([]byte{5, 0})
		var req [4]byte
		if _, err = io.ReadFull(c, req[:]); err != nil {
			errCh <- err
			return
		}
		if req[3] != 1 {
			errCh <- fmt.Errorf("SOCKS target not IPv4: %v", req)
			return
		}
		var addr [6]byte
		if _, err = io.ReadFull(c, addr[:]); err != nil {
			errCh <- err
			return
		}
		if net.IP(addr[:4]).String() != "8.8.8.8" || binary.BigEndian.Uint16(addr[4:]) != 80 {
			errCh <- fmt.Errorf("unexpected SOCKS destination %v", addr)
			return
		}
		_, _ = c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
		request, err := http.ReadRequest(bufio.NewReader(c))
		if err != nil {
			errCh <- err
			return
		}
		if request.Host != "public.example" {
			errCh <- fmt.Errorf("host changed: %s", request.Host)
			return
		}
		_, err = io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
		errCh <- err
	}()
	lookup := func(context.Context, string, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("8.8.8.8")}, nil
	}
	client := &http.Client{Transport: testPinnedProxy(t, "socks5://"+ln.Addr().String(), lookup), Timeout: 3 * time.Second}
	resp, err := client.Get("http://public.example/sub")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if err := <-errCh; err != nil {
		t.Fatal(err)
	}
}

func TestExplicitProxyAndReservedAddressPolicy(t *testing.T) {
	for _, raw := range []string{"ftp://proxy.example:21", "proxy.example:8080", "http://", "http://proxy.example/path", "http://proxy.example?q=1"} {
		if ValidateSubscriptionProxy(raw) == nil {
			t.Errorf("accepted bad proxy %q", raw)
		}
	}
	for _, raw := range []string{"http://127.0.0.1:7890", "https://proxy.example:443", "socks5://user:pass@proxy.example:1080", "socks5h://proxy.example:1080"} {
		if err := ValidateSubscriptionProxy(raw); err != nil {
			t.Errorf("valid proxy %q: %v", raw, err)
		}
	}
	for _, ip := range []string{"10.0.0.1", "169.254.169.254", "100.64.0.1", "192.0.2.1", "198.51.100.1", "203.0.113.1", "240.0.0.1", "2001:db8::1", "64:ff9b::a00:1", "2002:0a00:0001::1", "::ffff:192.168.1.1"} {
		if isPublicOrLoopbackIP(netip.MustParseAddr(ip)) {
			t.Errorf("unsafe target allowed: %s", ip)
		}
	}
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.URL.Host, "10.20.30.40") {
			t.Errorf("unexpected proxy target: %s", r.URL)
		}
		_, _ = io.WriteString(w, "ok")
	}))
	defer proxy.Close()
	if data, err := fetchWithPolicyStatus("http://10.20.30.40/sub", "test", 2, proxy.URL, false, true, nil); err != nil || string(data) != "ok" {
		t.Fatalf("explicit private opt-in failed: %q %v", data, err)
	}
	if _, err := fetchWithPolicyStatus("http://10.20.30.40/sub", "test", 2, proxy.URL, false, false, nil); err == nil {
		t.Fatal("private target accepted without opt-in")
	}
	if _, err := fetchWithPolicyStatus("http://8.8.8.8/sub", "test", 2, proxy.URL, true, true, nil); err == nil {
		t.Fatal("provider accepted unverifiable proxy")
	}
}

func TestPinnedProxyRejectsDNSRebindingOnRedirect(t *testing.T) {
	var lookups atomic.Int32
	var hits atomic.Int32
	proxy := testTunnelProxy(t, func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Location", "/next")
		w.WriteHeader(http.StatusFound)
	})
	defer proxy.Close()
	lookup := func(context.Context, string, string) ([]netip.Addr, error) {
		if lookups.Add(1) == 1 {
			return []netip.Addr{netip.MustParseAddr("8.8.8.8")}, nil
		}
		return []netip.Addr{netip.MustParseAddr("169.254.169.254")}, nil
	}
	client := &http.Client{Transport: testPinnedProxy(t, proxy.URL, lookup), Timeout: 2 * time.Second}
	if resp, err := client.Get("http://rebind.example/start"); err == nil {
		resp.Body.Close()
		t.Fatal("DNS rebind accepted")
	}
	if hits.Load() != 1 || lookups.Load() != 2 {
		t.Fatalf("redirect was not rechecked: hits=%d lookups=%d", hits.Load(), lookups.Load())
	}
}

func TestProxyConnectHeaderLimitAndCancellation(t *testing.T) {
	for _, tc := range []struct {
		name    string
		payload string
		timeout time.Duration
		want    string
	}{
		{"oversized", "HTTP/1.1 200 OK\r\nX-Fill: " + strings.Repeat("x", 70*1024), time.Second, "64 KiB"},
		{"cancelled", "", 50 * time.Millisecond, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer ln.Close()
			done := make(chan struct{})
			go func() {
				defer close(done)
				c, err := ln.Accept()
				if err != nil {
					return
				}
				defer c.Close()
				if _, err = http.ReadRequest(bufio.NewReader(c)); err != nil {
					return
				}
				if tc.payload != "" {
					_, _ = io.WriteString(c, tc.payload)
				}
				_, _ = io.Copy(io.Discard, c)
			}()
			lookup := func(context.Context, string, string) ([]netip.Addr, error) {
				return []netip.Addr{netip.MustParseAddr("8.8.8.8")}, nil
			}
			client := &http.Client{Transport: testPinnedProxy(t, "http://"+ln.Addr().String(), lookup), Timeout: tc.timeout}
			resp, err := client.Get("http://public.example/sub")
			if err == nil {
				resp.Body.Close()
				t.Fatal("expected failure")
			}
			if tc.want != "" && !strings.Contains(err.Error(), tc.want) {
				t.Errorf("unexpected error: %v", err)
			}
			if tc.want == "" {
				var netErr net.Error
				if !errors.Is(err, context.DeadlineExceeded) && (!errors.As(err, &netErr) || !netErr.Timeout()) {
					t.Errorf("expected timeout error: %v", err)
				}
			}
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				t.Fatal("proxy connection not closed")
			}
		})
	}
}

func TestExplicitLANProxyAccepted(t *testing.T) {
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Skip(err)
	}
	var ln net.Listener
	for _, addr := range addrs {
		p, err := netip.ParsePrefix(addr.String())
		if err != nil || !p.Addr().Is4() || !p.Addr().IsPrivate() {
			continue
		}
		ln, err = net.Listen("tcp", net.JoinHostPort(p.Addr().String(), "0"))
		if err == nil {
			break
		}
	}
	if ln == nil {
		t.Skip("no bindable LAN address")
	}
	defer ln.Close()
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodConnect {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		conn, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
		if _, err := http.ReadRequest(rw.Reader); err != nil {
			return
		}
		_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
	})}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()
	data, err := fetchWithPolicyStatus("http://127.0.0.1/sub", "test", 3, "http://"+ln.Addr().String(), false, false, nil)
	if err != nil || string(data) != "ok" {
		t.Fatalf("trusted LAN proxy rejected: %q %v", data, err)
	}
}

func TestPinnedProxyFallsBackToNextCheckedIP(t *testing.T) {
	var hits atomic.Int32
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.Host == "8.8.8.8:80" {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		if r.Method != http.MethodConnect || r.Host != "1.1.1.1:80" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		conn, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = io.WriteString(conn, "HTTP/1.1 200 Connection Established\r\n\r\n")
		if _, err := http.ReadRequest(rw.Reader); err != nil {
			return
		}
		_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
	}))
	defer proxy.Close()
	lookup := func(context.Context, string, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("1.1.1.1")}, nil
	}
	client := &http.Client{Transport: testPinnedProxy(t, proxy.URL, lookup), Timeout: 2 * time.Second}
	resp, err := client.Get("http://public.example/sub")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if hits.Load() != 2 {
		t.Fatalf("second checked IP not attempted: %d", hits.Load())
	}
}
