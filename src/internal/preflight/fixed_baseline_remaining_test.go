package preflight

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"testing"

	"github.com/antryx/nodechecker/internal/parser"
)

func TestFixedBaselineUntrustedDNSSkipsSystemLookupAndProbe(t *testing.T) {
	for _, dnsServers := range [][]string{
		{"https://dns.example.invalid/dns-query"},
		{"192.0.2.53", "not a valid DNS server"},
	} {
		entries := []parser.NodeEntry{{RawConfig: map[string]any{"server": "untrusted.preflight-test.invalid", "port": 443}}}
		lookups, dials := 0, 0
		res := run(
			context.Background(), entries, Options{DNSServers: dnsServers, EnableIPv6: true},
			func(context.Context, string) ([]netip.Addr, error) {
				lookups++
				return []netip.Addr{netip.MustParseAddr("192.0.2.44")}, nil
			},
			func(context.Context, string, string) (net.Conn, error) {
				dials++
				return nil, errors.New("must not dial")
			},
		)
		if lookups != 0 || dials != 0 {
			t.Fatalf("untrusted DNS must skip system lookup and probe: lookups=%d dials=%d (%+v)", lookups, dials, res)
		}
		if !res.untrustedHints || len(res.Hints().NoAnswer) != 0 || len(res.Hints().Unreachable) != 0 {
			t.Fatalf("untrusted DNS produced hints: %+v", res)
		}
	}
}

func TestFixedBaselineTruncatedIPSampleDoesNotBecomeUnreachable(t *testing.T) {
	ips := make([]netip.Addr, 0, maxIPsPerHost+4)
	for i := 1; i <= maxIPsPerHost+4; i++ {
		ips = append(ips, netip.MustParseAddr(fmt.Sprintf("192.0.2.%d", i)))
	}
	entries := []parser.NodeEntry{{RawConfig: map[string]any{"server": "truncated.preflight-test.invalid", "port": 443}}}
	res := run(
		context.Background(), entries, Options{EnableIPv6: true},
		func(context.Context, string) ([]netip.Addr, error) { return ips, nil },
		func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("refused") },
	)
	if !res.Truncated {
		t.Fatalf("expected sample truncation to be recorded: %+v", res)
	}
	if len(res.Unreachable) != 0 || len(res.NoCommon) != 0 {
		t.Fatalf("incomplete sample produced a negative conclusion: %+v", res)
	}
	if len(res.Hints().Unreachable) != 0 {
		t.Fatalf("truncated sample leaked into tester hints: %+v", res.Hints())
	}
}
