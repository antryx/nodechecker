package preflight

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"testing"

	"github.com/antryx/nodechecker/internal/parser"
)

func TestProbeHostOnlyPinsIPsReachableOnEveryUsedPort(t *testing.T) {
	ips := []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("192.0.2.2")}
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr == "192.0.2.1:443" || addr == "192.0.2.2:443" || addr == "192.0.2.2:8443" {
			client, server := net.Pipe()
			server.Close()
			return client, nil
		}
		return nil, errors.New("unreachable")
	}
	got, probes, anyReachable := probeHost(context.Background(), []string{"443", "8443"}, ips, dial, make(chan struct{}, 4))
	if !anyReachable || probes != 4 || !slices.Equal(got, ips[1:]) {
		t.Fatalf("pinned=%v probes=%d; want only the IP reachable on both ports", got, probes)
	}
}

func TestRunDoesNotPinWhenPortsHaveDisjointIPs(t *testing.T) {
	ips := []netip.Addr{netip.MustParseAddr("192.0.2.11"), netip.MustParseAddr("192.0.2.12")}
	lookup := func(context.Context, string) ([]netip.Addr, error) { return ips, nil }
	dial := func(ctx context.Context, network, addr string) (net.Conn, error) {
		if addr == "192.0.2.11:443" || addr == "192.0.2.12:8443" {
			client, server := net.Pipe()
			server.Close()
			return client, nil
		}
		return nil, errors.New("unreachable")
	}
	const host = "disjoint.preflight-test.invalid"
	entries := []parser.NodeEntry{
		{RawConfig: map[string]any{"server": host, "port": 443}},
		{RawConfig: map[string]any{"server": host, "port": 8443}},
	}
	result := run(context.Background(), entries, Options{}, lookup, dial)
	if result.Pinned != 0 || len(result.Unreachable) != 0 || !slices.Equal(result.NoCommon, []string{host}) {
		t.Fatalf("partial reachability must fall back to DNS, got %+v", result)
	}
}

func TestUDPHostnameIsNotPinnedByTCPPeer(t *testing.T) {
	const host = "mixed-udp.preflight-test.invalid"
	entries := []parser.NodeEntry{
		{Type: "ss", RawConfig: map[string]any{"server": host, "port": 443}},
		{Type: "hysteria2", RawConfig: map[string]any{"server": host, "port": 8443}},
	}
	lookup := func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("192.0.2.30")}, nil
	}
	dial := func(context.Context, string, string) (net.Conn, error) {
		client, server := net.Pipe()
		server.Close()
		return client, nil
	}
	result := run(context.Background(), entries, Options{}, lookup, dial)
	if result.Pinned != 0 {
		t.Fatalf("TCP pin also affects UDP node with same hostname: %+v", result)
	}
}
