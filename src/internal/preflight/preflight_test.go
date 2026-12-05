package preflight

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/metacubex/mihomo/component/resolver"

	"github.com/antryx/nodechecker/internal/parser"
)

func TestCollectTargets(t *testing.T) {
	entries := []parser.NodeEntry{
		{Index: 1, RawConfig: map[string]any{"server": "CDN.Example.com", "port": "443"}},                     // 域名 A（大写）
		{Index: 2, RawConfig: map[string]any{"server": "cdn.example.com", "port": 443}},                       // 同域名，int 端口
		{Index: 3, RawConfig: map[string]any{"server": "cdn.example.com.", "port": float64(8443)}},            // 同域名（带尾点），第二端口
		{Index: 4, RawConfig: map[string]any{"server": "1.2.3.4", "port": "443"}},                             // IP 直连：跳过
		{Index: 5, RawConfig: map[string]any{"server": "2001:db8::1", "port": "443"}},                         // IPv6 直连：跳过
		{Index: 6, RawConfig: map[string]any{"server": "other.example.org", "port": "2087"}},                  // 域名 B
		{Index: 7, RawConfig: map[string]any{"server": "noport.example.org"}},                                 // 缺端口：跳过
		{Index: 8, ParseError: "broken"},                                                                      // 解析失败：跳过
		{Index: 9, RawConfig: map[string]any{"server": "*.wild.example.org", "port": "443"}},                  // 通配：跳过
		{Index: 10, RawConfig: map[string]any{"server": "badport.example.org", "port": "https"}},              // 端口非数字：跳过
		{Index: 11, Type: "hysteria2", RawConfig: map[string]any{"server": "udp.example.net", "port": "443"}}, // UDP 协议：跳过
		{Index: 12, Type: "TUIC", RawConfig: map[string]any{"server": "udp2.example.net", "port": "443"}},     // UDP 协议：跳过
		{Index: 13, Type: "hysteria", RawConfig: map[string]any{"server": "udp3.example.net", "port": "443"}},
		{Index: 14, Type: "hy", RawConfig: map[string]any{"server": "udp4.example.net", "port": "443"}},
		{Index: 15, Type: "wireguard", RawConfig: map[string]any{"server": "udp5.example.net", "port": "51820"}},
		{Index: 16, Type: "wg", RawConfig: map[string]any{"server": "udp6.example.net", "port": "51820"}},
		{Index: 17, Type: "masque", RawConfig: map[string]any{"server": "udp7.example.net", "port": "443"}},
	}
	targets, skipped := collectTargets(entries)
	if skipped != 13 {
		t.Fatalf("skipped = %d, want 13", skipped)
	}
	if len(targets) != 2 {
		t.Fatalf("targets = %d, want 2: %+v", len(targets), targets)
	}
	if targets[0].host != "CDN.Example.com" {
		t.Errorf("targets[0].host = %q, want first-seen spelling", targets[0].host)
	}
	if want := []string{"443", "8443"}; !slices.Equal(targets[0].ports, want) {
		t.Errorf("targets[0].ports = %v, want %v", targets[0].ports, want)
	}
	if targets[1].host != "other.example.org" || !slices.Equal(targets[1].ports, []string{"2087"}) {
		t.Errorf("targets[1] = %+v", targets[1])
	}
}

func TestServerHostPort(t *testing.T) {
	cases := []struct {
		raw  map[string]any
		host string
		port string
		ok   bool
	}{
		{map[string]any{"server": " a.example.com ", "port": "443"}, "a.example.com", "443", true},
		{map[string]any{"server": "a.example.com:8443"}, "a.example.com", "8443", true},
		{map[string]any{"server": "[2001:db8::1]:443"}, "2001:db8::1", "443", false}, // IPv6 直连
		{map[string]any{"server": "10.0.0.1", "port": 443}, "", "", false},
		{map[string]any{"server": "a.example.com", "port": "0"}, "", "", false},
		{map[string]any{"server": "a.example.com", "port": nil}, "", "", false},
		{map[string]any{"server": "+.example.com", "port": "443"}, "", "", false},
	}
	for i, tc := range cases {
		host, port, ok := serverHostPort(tc.raw)
		if ok != tc.ok || (ok && (host != tc.host || port != tc.port)) {
			t.Errorf("case %d: got (%q, %q, %v), want (%q, %q, %v)", i, host, port, ok, tc.host, tc.port, tc.ok)
		}
	}
}

func TestPlainDNSAddr(t *testing.T) {
	if got, isOK := plainDNSAddr("223.5.5.5"); !isOK || got != "223.5.5.5:53" {
		t.Errorf("plainDNSAddr(223.5.5.5) = %q,%v", got, isOK)
	}
	if got, isOK := plainDNSAddr(" 1.1.1.1:5353 "); !isOK || got != "1.1.1.1:5353" {
		t.Errorf("plainDNSAddr(1.1.1.1:5353) = %q,%v", got, isOK)
	}
	for _, bad := range []string{"", "https://doh.example/dns-query", "system", "8.8.8.8:abc"} {
		if got, isOK := plainDNSAddr(bad); isOK {
			t.Errorf("plainDNSAddr(%q) should fail, got %q", bad, got)
		}
	}
}

func TestRunPinsOnlyReachableIPs(t *testing.T) {
	aliveLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("loopback listen unavailable: %v", err)
	}
	defer aliveLn.Close()
	go func() {
		for {
			c, err := aliveLn.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	alivePort := strconv.Itoa(aliveLn.Addr().(*net.TCPAddr).Port)

	// 先监听再关闭，得到一个确定未被监听的回环端口
	deadLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("loopback listen unavailable: %v", err)
	}
	deadPort := strconv.Itoa(deadLn.Addr().(*net.TCPAddr).Port)
	_ = deadLn.Close()

	loop := netip.MustParseAddr("127.0.0.1")
	lookup := func(ctx context.Context, host string) ([]netip.Addr, error) {
		switch host {
		case "alpha.preflight-test.invalid":
			return []netip.Addr{loop}, nil
		case "beta.preflight-test.invalid":
			return []netip.Addr{loop}, nil
		case "gamma.preflight-test.invalid":
			return nil, errors.New("no such host")
		}
		return nil, errors.New("unexpected host " + host)
	}

	entries := []parser.NodeEntry{
		{Index: 1, RawConfig: map[string]any{"server": "alpha.preflight-test.invalid", "port": alivePort}},
		{Index: 2, RawConfig: map[string]any{"server": "alpha.preflight-test.invalid", "port": deadPort}},
		{Index: 3, RawConfig: map[string]any{"server": "beta.preflight-test.invalid", "port": deadPort}},
		{Index: 4, RawConfig: map[string]any{"server": "gamma.preflight-test.invalid", "port": alivePort}},
		{Index: 5, RawConfig: map[string]any{"server": "10.0.0.1", "port": alivePort}}, // IP 直连，跳过
	}

	res := run(context.Background(), entries, Options{}, lookup, systemDial)
	if res.Hosts != 3 || res.Pinned != 1 || res.Skipped != 1 {
		t.Fatalf("hosts/pinned/skipped = %d/%d/%d, want 3/1/1 (result %+v)", res.Hosts, res.Pinned, res.Skipped, res)
	}
	if !slices.Equal(res.Unreachable, []string{"beta.preflight-test.invalid"}) {
		t.Errorf("unreachable = %v", res.Unreachable)
	}
	if !slices.Equal(res.NoAnswer, []string{"gamma.preflight-test.invalid"}) {
		t.Errorf("noAnswer = %v", res.NoAnswer)
	}
	if res.Probes != 3 { // alpha: 可达端口 + 不可达端口；beta: 不可达端口
		t.Errorf("probes = %d, want 3", res.Probes)
	}
	if res.TimedOut {
		t.Error("should not time out")
	}

	// 钉住效果：Mihomo hosts 里 alpha 只剩可达 IP，beta 不应被钉住
	hv, ok := resolver.DefaultHosts.Search("alpha.preflight-test.invalid", false)
	if !ok {
		t.Fatal("alpha.preflight-test.invalid 未钉入 mihomo hosts")
	}
	if !slices.Equal(hv.IPs, []netip.Addr{loop}) {
		t.Errorf("pinned IPs = %v, want [127.0.0.1]", hv.IPs)
	}
	if _, ok := resolver.DefaultHosts.Search("beta.preflight-test.invalid", false); ok {
		t.Error("全部不可达的域名不应被钉住")
	}

	summary := res.Summary()
	for _, want := range []string{"服务器域名 3 个", "锁定可达 IP 1 个", "未锁定 2 个", "beta.preflight-test.invalid", "DNS 无结果"} {
		if !strings.Contains(summary, want) {
			t.Errorf("summary %q should contain %q", summary, want)
		}
	}
}

func TestRunIPv6DisabledIgnoresAAAA(t *testing.T) {
	v4 := netip.MustParseAddr("127.0.0.1")
	v6 := netip.MustParseAddr("::1")
	ips := sampleIPs(context.Background(), "x.preflight-test.invalid", nil, false,
		func(ctx context.Context, host string) ([]netip.Addr, error) {
			return []netip.Addr{v6, v4}, nil
		})
	if !slices.Equal(ips, []netip.Addr{v4}) {
		t.Errorf("sampleIPs with ipv6 disabled = %v, want [127.0.0.1]", ips)
	}
	ips = sampleIPs(context.Background(), "x.preflight-test.invalid", nil, true,
		func(ctx context.Context, host string) ([]netip.Addr, error) {
			return []netip.Addr{v6, v4, v4}, nil
		})
	if !slices.Equal(ips, []netip.Addr{v4, v6}) {
		t.Errorf("sampleIPs with ipv6 enabled = %v, want [127.0.0.1 ::1] (v4 first, deduped)", ips)
	}
}

func TestSummaryEmptyWithoutHosts(t *testing.T) {
	if (Result{Skipped: 5}).Summary() != "" {
		t.Error("Summary should be empty when there is nothing to preflight")
	}
	if s := (Result{Hosts: 7, Unreachable: []string{"a", "b", "c", "d", "e", "f"}}).Summary(); !strings.Contains(s, "等 6 个") {
		t.Errorf("long list should be abbreviated: %q", s)
	}
}

// 写入可并行进行，但读取必须等 Run / 所有写入结束。
func TestConcurrentPinHost(t *testing.T) {
	ips := []netip.Addr{netip.MustParseAddr("192.0.2.1")}
	var wg sync.WaitGroup
	for i := 0; i < 32; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				if err := pinHost(fmt.Sprintf("pin-test-%d-%d.invalid", i, j), ips); err != nil {
					t.Error(err)
				}
			}
		}(i)
	}
	wg.Wait()
	for i := 0; i < 32; i++ {
		for j := 0; j < 20; j++ {
			host := fmt.Sprintf("pin-test-%d-%d.invalid", i, j)
			hv, ok := resolver.DefaultHosts.Search(host, false)
			if !ok || !slices.Equal(hv.IPs, ips) {
				t.Errorf("missing or incorrect pinned host %s", host)
			}
		}
	}
}
