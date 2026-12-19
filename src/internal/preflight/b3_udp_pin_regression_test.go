package preflight

import (
	"context"
	"net"
	"net/netip"
	"testing"

	"github.com/metacubex/mihomo/component/resolver"

	"github.com/antryx/nodechecker/internal/parser"
)

func TestCollectTargetsProtectsUDPOnlyAndPeerDomains(t *testing.T) {
	entries := []parser.NodeEntry{
		{Type: "mieru", RawConfig: map[string]any{"server": "mieru.example", "port-range": "1000-1002"}},
		{Type: "http", RawConfig: map[string]any{"server": "mieru.example", "port": 443}},
		{Type: "http", RawConfig: map[string]any{"server": "transport.example", "transport": "udp"}},
		{Type: "http", RawConfig: map[string]any{"server": "transport.example", "port": 443}},
		{Type: "wireguard", RawConfig: map[string]any{"peers": []any{map[string]any{"server": "peer.example", "port": 51820}}}},
		{Type: "http", RawConfig: map[string]any{"server": "peer.example", "port": 443}},
		{Type: "http", RawConfig: map[string]any{"server": "tcp.example", "port": 443}},
	}
	targets, skipped := collectTargets(entries)
	if len(targets) != 1 || targets[0].host != "tcp.example" || skipped != 6 {
		t.Fatalf("UDP domains were not protected: targets=%+v skipped=%d", targets, skipped)
	}
}

func TestRunMixedPlainAndInvalidDNSDoesNotPinSystemLookup(t *testing.T) {
	const host = "mixed-invalid-dns.preflight-test.invalid"
	entries := []parser.NodeEntry{{RawConfig: map[string]any{"server": host, "port": 443}}}
	lookup := func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("192.0.2.45")}, nil
	}
	dial := func(context.Context, string, string) (net.Conn, error) {
		client, server := net.Pipe()
		_ = server.Close()
		return client, nil
	}
	res := run(context.Background(), entries, Options{DNSServers: []string{"192.0.2.53", "not a valid DNS server"}}, lookup, dial)
	if !res.untrustedHints || res.Pinned != 0 {
		t.Fatalf("invalid mixed DNS configuration unexpectedly pinned system DNS: %+v", res)
	}
	if _, ok := resolver.DefaultHosts.Search(host, false); ok {
		t.Fatal("invalid mixed DNS configuration pinned a system lookup result")
	}
}

func TestRunDoHOnlyDoesNotPinSystemLookup(t *testing.T) {
	const host = "doh-only-pin.preflight-test.invalid"
	entries := []parser.NodeEntry{{RawConfig: map[string]any{"server": host, "port": 443}}}
	lookup := func(context.Context, string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("192.0.2.44")}, nil
	}
	dial := func(context.Context, string, string) (net.Conn, error) {
		client, server := net.Pipe()
		_ = server.Close()
		return client, nil
	}
	res := run(context.Background(), entries, Options{DNSServers: []string{"https://dns.example.invalid/dns-query"}}, lookup, dial)
	if !res.untrustedHints || res.Pinned != 0 {
		t.Fatalf("DoH-only result unexpectedly pinned system DNS: %+v", res)
	}
	if _, ok := resolver.DefaultHosts.Search(host, false); ok {
		t.Fatal("system lookup result was pinned despite DoH-only DNS configuration")
	}
}
