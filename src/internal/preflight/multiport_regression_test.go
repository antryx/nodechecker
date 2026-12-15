package preflight

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"testing"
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
	got, probes := probeHost(context.Background(), []string{"443", "8443"}, ips, dial, make(chan struct{}, 4))
	if probes != 4 || !slices.Equal(got, ips[1:]) {
		t.Fatalf("pinned=%v probes=%d; want only the IP reachable on both ports", got, probes)
	}
}
