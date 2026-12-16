package preflight

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/antryx/nodechecker/internal/parser"
)

func TestP6HintsNormalizedAndUDPHelper(t *testing.T) {
	r := Result{
		NoAnswer:    []string{"  BAD.Example.COM. ", " "},
		Unreachable: []string{"DEAD.Node.Invalid."},
	}
	h := r.Hints()
	if !h.NoAnswer["bad.example.com"] {
		t.Fatalf("expected normalized NoAnswer hint, got %#v", h.NoAnswer)
	}
	if !h.Unreachable["dead.node.invalid"] {
		t.Fatalf("expected normalized Unreachable hint, got %#v", h.Unreachable)
	}
	if len(h.NoAnswer) != 1 || len(h.Unreachable) != 1 {
		t.Fatalf("unexpected hint sizes: %#v", h)
	}
	for _, proto := range []string{"hysteria2", "TUIC", "wireguard", "hy2", "masque"} {
		if !IsUDPType(proto) {
			t.Errorf("IsUDPType(%q) = false, want true", proto)
		}
	}
	for _, proto := range []string{"vless", "vmess", "trojan", "ss", "http"} {
		if IsUDPType(proto) {
			t.Errorf("IsUDPType(%q) = true, want false", proto)
		}
	}
}

func TestP6SampleIPsGraceWindow(t *testing.T) {
	// 黑洞本地 UDP 监听：收包但不回包，确定性模拟单区超时 DNS（3s）
	blackhole, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	defer blackhole.Close()

	fastIP := netip.MustParseAddr("198.51.100.7")
	start := time.Now()
	ips := sampleIPs(context.Background(), "fast.example.invalid", []string{blackhole.LocalAddr().String()}, false,
		func(context.Context, string) ([]netip.Addr, error) {
			return []netip.Addr{fastIP}, nil
		},
	)
	elapsed := time.Since(start)
	if len(ips) != 1 || ips[0] != fastIP {
		t.Fatalf("sampleIPs = %v, want [%v]", ips, fastIP)
	}
	if elapsed > 1200*time.Millisecond {
		t.Fatalf("sampleIPs took %v, expected grace window (~250ms) to cancel slow DNS well before 3s", elapsed)
	}
}

func TestP6ProbeHostSortedByRTT(t *testing.T) {
	slowIP := netip.MustParseAddr("10.0.0.1")
	fastIP := netip.MustParseAddr("10.0.0.2")
	dial := func(ctx context.Context, _, addr string) (net.Conn, error) {
		host, _, _ := net.SplitHostPort(addr)
		if host == slowIP.String() {
			time.Sleep(80 * time.Millisecond)
		} else {
			time.Sleep(5 * time.Millisecond)
		}
		c1, c2 := net.Pipe()
		_ = c2.Close()
		return c1, nil
	}
	alive, probes, anyReachable := probeHost(
		context.Background(),
		[]string{"443"},
		[]netip.Addr{slowIP, fastIP},
		dial,
		make(chan struct{}, 4),
	)
	if !anyReachable || probes != 2 || len(alive) != 2 {
		t.Fatalf("unexpected probeHost result: alive=%v probes=%d any=%v", alive, probes, anyReachable)
	}
	if alive[0] != fastIP || alive[1] != slowIP {
		t.Fatalf("alive order = %v, want [%v %v] (lowest RTT first)", alive, fastIP, slowIP)
	}
}

func TestP6RunTimeoutDoesNotPolluteNoAnswer(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	entries := []parser.NodeEntry{
		{Index: 1, Type: "vless", RawConfig: map[string]any{"server": "timeout.preflight-test.invalid", "port": 443}},
	}
	res := run(ctx, entries, Options{}, func(context.Context, string) ([]netip.Addr, error) {
		cancel()
		return nil, context.Canceled
	}, func(context.Context, string, string) (net.Conn, error) {
		t.Fatal("dial should not be called after context cancel")
		return nil, nil
	})
	if !res.TimedOut {
		t.Fatalf("expected TimedOut=true, got %+v", res)
	}
	if len(res.NoAnswer) != 0 || len(res.Unreachable) != 0 {
		t.Fatalf("aborted host must not pollute hints: NoAnswer=%v Unreachable=%v", res.NoAnswer, res.Unreachable)
	}
}
