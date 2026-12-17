package preflight

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"testing"

	"github.com/antryx/nodechecker/internal/parser"
)

func TestB3DoHOnlyDNSDoesNotTrustNoAnswer(t *testing.T) {
	entries := []parser.NodeEntry{
		{Index: 1, Type: "vless", RawConfig: map[string]any{"server": "doh-only.preflight-test.invalid", "port": 443}},
	}
	res := run(
		context.Background(),
		entries,
		Options{DNSServers: []string{"https://dns.example.invalid/dns-query"}},
		func(context.Context, string) ([]netip.Addr, error) {
			return nil, &net.DNSError{Err: "no such host", IsNotFound: true}
		},
		func(context.Context, string, string) (net.Conn, error) {
			t.Fatal("dial should not be called when lookup returned no IPs")
			return nil, nil
		},
	)
	if !res.untrustedHints {
		t.Fatalf("expected untrustedHints=true for DoH-only DNS, got %+v", res)
	}
	if h := res.Hints(); len(h.NoAnswer) != 0 || len(h.Unreachable) != 0 {
		t.Fatalf("DoH-only DNS must not trust system NXDOMAIN in Hints(), got %+v", h)
	}
}

func TestB3SampleIPsDetailedDistinguishesNoSuchHostFromTimeout(t *testing.T) {
	ips, allErrored := sampleIPsDetailed(
		context.Background(),
		"nx.example.invalid",
		[]string{"https://dns.example.invalid/dns-query"},
		false,
		func(context.Context, string) ([]netip.Addr, error) {
			return nil, errors.New("lookup nx.example.invalid: no such host")
		},
	)
	if len(ips) != 0 || allErrored {
		t.Fatalf("expected NXDOMAIN not treated as transient error, got ips=%v allErrored=%v", ips, allErrored)
	}

	ips, allErrored = sampleIPsDetailed(
		context.Background(),
		"timeout.example.invalid",
		[]string{"https://dns.example.invalid/dns-query"},
		false,
		func(context.Context, string) ([]netip.Addr, error) {
			return nil, context.DeadlineExceeded
		},
	)
	if len(ips) != 0 || !allErrored {
		t.Fatalf("expected timeout treated as allErrored=true, got ips=%v allErrored=%v", ips, allErrored)
	}

	if !isNoSuchHostErr(&net.DNSError{Err: "not found", IsNotFound: true}) {
		t.Fatal("expected *net.DNSError with IsNotFound=true to match")
	}
}

func TestB3ProbeHostFallbackEliminatesPortOrderDependence(t *testing.T) {
	ip := netip.MustParseAddr("192.0.2.55")
	dial := func(ctx context.Context, _, addr string) (net.Conn, error) {
		_, port, _ := net.SplitHostPort(addr)
		if port == "8443" {
			c1, c2 := net.Pipe()
			_ = c2.Close()
			return c1, nil
		}
		return nil, errors.New("refused")
	}

	alive1, _, any1 := probeHost(context.Background(), []string{"443", "8443"}, []netip.Addr{ip}, dial, make(chan struct{}, 2))
	alive2, _, any2 := probeHost(context.Background(), []string{"8443", "443"}, []netip.Addr{ip}, dial, make(chan struct{}, 2))
	if len(alive1) != 0 || len(alive2) != 0 {
		t.Fatalf("partial port reachability must not pin IP: alive1=%v alive2=%v", alive1, alive2)
	}
	if !any1 || !any2 {
		t.Fatalf("anyReachable must be independent of port order: [443,8443]=%v [8443,443]=%v", any1, any2)
	}
}
