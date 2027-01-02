package tester

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/antryx/nodechecker/internal/config"
	"github.com/antryx/nodechecker/internal/proxyclient"
)

func TestAuditSpeedRejectHTMLAndFallBack(t *testing.T) {
	var fallback atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/bad" {
			w.Header().Set("Content-Type", "text/html")
			fmt.Fprint(w, "<!DOCTYPE html><html>Access denied", strings.Repeat("x", 70000), "</html>")
			return
		}
		fallback.Add(1)
		w.Header().Set("Content-Type", "text/plain")
		fmt.Fprint(w, strings.Repeat("test data", 8000))
	}))
	defer srv.Close()
	cfg := config.DefaultConfig()
	cfg.SpeedTest.DownloadURL = srv.URL + "/bad"
	cfg.SpeedTest.FallbackURLs = []string{srv.URL + "/good"}
	cfg.SpeedTest.Streams = 1
	cfg.SpeedTest.TimeoutSec = 5
	pc := &proxyclient.Client{Transport: &http.Transport{}}
	defer pc.Transport.CloseIdleConnections()
	got := (&Runner{cfg: cfg}).measureDownloadSpeedDetailed(context.Background(), pc).mbps
	if got <= 0 || fallback.Load() != 1 {
		t.Fatalf("fallback=%d speed=%.2f", fallback.Load(), got)
	}
}
func TestAuditGeoKeepsIPAndCountryTogether(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Host {
		case "cp.cloudflare.com":
			fmt.Fprint(w, "ip=203.0.113.1\nloc=XX\n")
		case "www.cloudflare.com":
			fmt.Fprint(w, "ip=203.0.113.2\nloc=US\n")
		default:
			w.WriteHeader(500)
		}
	}))
	defer srv.Close()
	tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "tcp", srv.Listener.Addr().String())
	}}
	defer tr.CloseIdleConnections()
	ip, country := (&Runner{}).detectLandingGeo(context.Background(), &proxyclient.Client{Transport: tr})
	if ip != "203.0.113.2" || country != "US" {
		t.Fatalf("got %s %s", ip, country)
	}
}

func TestAuditCloudflareByteParameterPreservesOtherParameters(t *testing.T) {
	got := adjustCloudflareBytesParam("https://speed.cloudflare.com/__down?bytes=100&foo=bar#frag", 42)
	if got != "https://speed.cloudflare.com/__down?bytes=42&foo=bar#frag" {
		t.Fatalf("got %q", got)
	}
	other := "https://speed.cloudflare.com.example/__down?bytes=100"
	if got := adjustCloudflareBytesParam(other, 42); got != other {
		t.Fatalf("unexpected change: %q", got)
	}
}

func TestAuditQUICCertificateFailureClassification(t *testing.T) {
	_, got := classifyRequestError(fmt.Errorf("CRYPTO_ERROR 0x12a certificate fingerprints do not match"))
	if !strings.Contains(got, "证书") {
		t.Fatalf("unexpected classification: %s", got)
	}
}
